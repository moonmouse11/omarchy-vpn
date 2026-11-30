"""V2 logical ownership and disconnect through the original keeper, never slot stop."""

import contextlib
import fcntl
import json
import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import fsutil
from providers.common import interfaceclaims
from providers.common.types import ActionResult

# Keep fencing if the endpoint disappears before the child reaches its first claim.
CLAIM_ENV = "OMARCHY_VPN_KEEPER_V2"


def read(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text())
    except OSError, ValueError:
        return None
    return value if isinstance(value, dict) else None


@contextlib.contextmanager
def locked(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def spawn_keeper(path: Path, command: list[str], popen, **metadata):
    """Publish the child's authorization before it can acquire its first-claim lock."""
    with locked(path):
        path.unlink(missing_ok=True)
        keeper = popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            env={**os.environ, CLAIM_ENV: "1"},
        )
        start = process_start(keeper.pid)
        if start is None:
            raise OSError("Cannot verify the spawned Happ keeper")
        fsutil.write_json_atomic(
            path,
            {
                **metadata,
                "protocol": "v2",
                "status": "connecting",
                "pid": keeper.pid,
                "keeper_start": start,
            },
        )
        return keeper


def claim(path: Path, state: dict) -> bool:
    with locked(path):
        current = read(path)
        if (
            not current
            or current.get("status") != "connecting"
            or current.get("pid") != state.get("pid")
            or current.get("keeper_start") != state.get("keeper_start")
            or not keeper_alive(current)
        ):
            return False
        fsutil.write_json_atomic(path, state)
        return True


def write_owned(path: Path, state: dict) -> None:
    with locked(path):
        current = read(path)
        if current is None or current.get("pid") != state.get("pid"):
            return
        fsutil.write_json_atomic(path, state)


def process_start(pid: object) -> str | None:
    if type(pid) is not int or pid <= 0:
        return None
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return None if fields[0] in ("Z", "X") else fields[19]
    except OSError, IndexError:
        return None


def _claim_matches(state: dict) -> bool:
    claim = state.get("claim")
    return (
        isinstance(claim, list)
        and len(claim) == 3
        and interfaceclaims._identity(claim[0]) == tuple(claim)
    )


def _process_matches(pid: object, start: object) -> bool:
    return isinstance(start, str) and bool(start) and process_start(pid) == start


def keeper_alive(state: dict) -> bool:
    return state.get("protocol") == "v2" and _process_matches(
        state.get("pid"), state.get("keeper_start")
    )


def generation_alive(state: dict) -> bool:
    return _process_matches(state.get("native_pid"), state.get("native_start")) or _claim_matches(
        state
    )


def owns_native(state: dict | None, *, interface: str | None = None) -> bool:
    if not state or state.get("protocol") != "v2" or state.get("status") != "connected":
        return False
    if (
        not _process_matches(state.get("pid"), state.get("keeper_start"))
        or not _process_matches(state.get("native_pid"), state.get("native_start"))
        or not _claim_matches(state)
    ):
        return False
    if interface is not None and state["claim"][0] != interface:
        return False
    from providers import happ  # noqa: PLC0415 — keep facade patch target

    response = happ._daemon_request("list") or {}
    return response.get("status") == "success" and any(
        p.get("process-id") == "xray-core"
        and p.get("running")
        and p.get("pid") == state["native_pid"]
        for p in response.get("processes", [])
    )


def bind(sock, state: dict, iface: str | None, owns_state) -> None:
    """Earn connected only after real TUN readiness and an exact kernel identity."""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not owns_state():
            raise OSError("Happ keeper superseded before tunnel readiness")
        identity = interfaceclaims._identity(iface)
        if identity:
            keeper_start, native_start = process_start(os.getpid()), process_start(sock.native_pid)
            if not keeper_start or not native_start:
                raise OSError("Happ process identity cannot be verified")
            state.update(
                protocol="v2",
                native_id="xray-core",
                native_pid=sock.native_pid,
                keeper_start=keeper_start,
                native_start=native_start,
                claim=list(identity),
            )
            return
        time.sleep(0.05)
    raise OSError("Happ acknowledged Xray but its tunnel did not become ready")


def stop_owned(path: Path, *, interface: str | None = None) -> ActionResult:
    with locked(path):
        state = read(path)
        connecting = bool(
            state
            and state.get("status") == "connecting"
            and keeper_alive(state)
            and (interface is None or state.get("interface") == interface)
        )
        if state is None or (not connecting and not owns_native(state, interface=interface)):
            return ActionResult(
                False, "Cannot verify this Happ connection's owner; disconnect it in its owning app"
            )
        path.unlink()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not keeper_alive(state) and not generation_alive(state):
            if connecting:
                from providers import happ  # noqa: PLC0415 — observer only, no slot stop

                response = happ._daemon_request("list") or {}
                if response.get("status") != "success" or any(
                    p.get("running") and p.get("process-id") == "xray-core"
                    for p in response.get("processes", [])
                ):
                    time.sleep(0.05)
                    continue
            return ActionResult(True, "Disconnected")
        time.sleep(0.05)
    return ActionResult(
        False, "Happ keeper did not release its tunnel before the disconnect deadline"
    )


def cancel_pending() -> list[tuple[str, ActionResult]]:
    """Switch-lock owner also cancels keepers not yet visible as live tunnels."""
    from providers import happ, keys  # noqa: PLC0415 — existing shim paths

    paths = [("Happ", happ.KEEPER_STATE, None)] + [
        (keys.LABELS[kind], keys._kind_meta(kind)[2], keys.IFACES[kind]) for kind in ("ss", "vless")
    ]
    results = []
    for name, path, interface in paths:
        state = read(path)
        if state and state.get("status") == "connecting" and keeper_alive(state):
            results.append((name, stop_owned(path, interface=interface)))
    return results
