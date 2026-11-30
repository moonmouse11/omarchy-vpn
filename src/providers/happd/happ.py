"""Happ (https://happ.su) provider.

Happ runs a privileged daemon (happd) that manages VPN core processes
(xray / sing-box / tun2proxy) over a length-prefixed JSON protocol on the
unix socket /tmp/happd.sock:

    frame  = 4-byte big-endian length + UTF-8 JSON payload

Client -> daemon actions:
    {"action": "get-privilege"} -> {"privilege-level": 2, ...}
    {"action": "list"} -> {"processes": [{"process-id": ..., "running": ...}]}
    {"action": "status", "process-id": "..."} -> {"running": bool, ...}
    {"action": "stop",   "process-id": "..."} -> graceful stop of a managed process
    {"action": "start",  "process-id": "...", "executable": "...",
     "arguments": [...], "stdin-data": "<core config JSON>",
     "environment": {...}}                      -> spawn a managed core process

Daemon -> client events (skipped): {"event": "started", ...}, {"event": "connected", ...}

Session ownership: happd reaps managed processes when the client connection
that started them disconnects (see "reclaim-session-processes" in the daemon
binary). A headless connect therefore needs a long-lived keeper process that
holds the socket open — see run_keeper() and the --happ-keeper entry point.

Headless connect: the GUI builds an xray config in memory and sends it as
"stdin-data" of a "start" frame. We build the same from the subscription
(happmeta.build_runtime_config()). Disconnect
and status always work headless via happd.
"""

import base64
import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import fsutil
import happmeta
import logutil
import notifyutil
from providers.common.types import ActionResult, VPNConnection, VPNProvider
from providers.happd import ipc, ownership

# Keep the legacy patch target; shared IPC validates both upstream endpoints.
HAPPD_SOCK = Path("/tmp/happd.sock")  # noqa: S108  # NOSONAR
HAPPD_V2_SOCK = ipc.V2_SOCKET
GUI_CONFIG = Path.home() / ".config" / "Happ.conf"
IFACE_PREFIX = "happ-"
XRAY_BIN = Path("/opt/happ/bin/core/xray")
ROUTING_DIR = Path.home() / ".local/share/Happ/routing"

SOCKET_TIMEOUT = 1.5
XRAY_TIMEOUT = 20  # seconds to wait for happd's start ack
# --status polls happd several times per tick (one per happd-backed provider);
# a short file cache cuts that churn — happd logs show constant connect noise.
PROCS_CACHE = Path.home() / ".cache/vpn-manager/happd-procs.json"
PROCS_CACHE_TTL = 3.0  # seconds


def _pub():
    import providers.happ as m  # noqa: PLC0415 — tests patch providers.happ

    return m


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    except subprocess.TimeoutExpired:
        return 1, f"timeout after 10s: {' '.join(cmd)}"
    output = (result.stdout + result.stderr).strip()
    return result.returncode, output


def _daemon_request(action: str, **params) -> dict | None:
    """Send one framed JSON request to happd and return its response.

    Returns None if the daemon is unreachable or times out.
    """
    pub = _pub()
    sock = None
    deadline = time.monotonic() + pub.SOCKET_TIMEOUT
    try:
        sock = ipc.open_session(
            pub.HAPPD_SOCK,
            pub.HAPPD_V2_SOCK,
            observer=action in ("list", "status", "get-privilege"),
            timeout=max(0.001, deadline - time.monotonic()),
        )
        request_id = f"wm-request-{time.time_ns()}"
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        ipc.send_frame(sock, {"action": action, "request-id": request_id, **params})
        while time.monotonic() < deadline:
            resp = ipc.read_frame(sock, deadline)
            allowed_ids = (
                (request_id,) if getattr(sock, "protocol", "legacy") == "v2" else (None, request_id)
            )
            if "event" in resp or resp.get("request-id") not in allowed_ids:
                continue
            return resp
    except OSError:
        return None
    finally:
        if sock is not None:
            sock.close()
    return None


def _daemon_running_processes(fresh: bool = False) -> list[str]:
    """happd's running managed process ids, with a short cross-process file
    cache (each --status tick is a fresh python process and would otherwise
    open a happd session per happd-backed provider). Pass fresh=True on
    action paths (connect/disconnect) to bypass the cache entirely."""
    pub = _pub()
    if not fresh:
        try:
            cached = json.loads(pub.PROCS_CACHE.read_text())
            if (
                isinstance(cached, dict)
                and isinstance(cached.get("at"), (int, float))
                and isinstance(cached.get("procs"), list)
                and pub.time.time() - cached.get("at", 0) < pub.PROCS_CACHE_TTL
            ):
                return [str(p) for p in cached["procs"]]
        except OSError, json.JSONDecodeError:
            pass
    resp = pub._daemon_request("list")
    if not resp or resp.get("status") != "success":
        return []
    procs = [
        p["process-id"]
        for p in resp.get("processes", [])
        if p.get("running") and p.get("process-id")
    ]
    if not fresh:
        with contextlib.suppress(OSError):
            fsutil.write_json_atomic(pub.PROCS_CACHE, {"at": pub.time.time(), "procs": procs})
    return procs


def _invalidate_procs_cache() -> None:
    """Call after any change we make to happd's processes: the --status
    tick's 3 s cache otherwise keeps reporting the old state (a stopped
    xray-core 'still running' named a phantom connection)."""
    with contextlib.suppress(OSError):
        _pub().PROCS_CACHE.unlink(missing_ok=True)


KEYS_PROCESS_PREFIX = "xray-keys-"
PING_PROCESS_PREFIX = "xray-ping-"  # delayping's short-lived probes


def _happ_processes(fresh: bool = False) -> list[str]:
    """Happ's own managed processes. The keys providers and the Ping
    button's probes run their xray through the same happd — those must not
    count as 'Happ connected' (phantom server in the menu) nor get stopped
    by a Happ disconnect."""
    pub = _pub()
    remote = pub._happ_processes
    if remote is not _happ_processes:
        return remote(fresh=fresh)
    procs_fn = pub._daemon_running_processes
    if procs_fn is not _daemon_running_processes:
        procs = procs_fn(fresh=fresh)
    else:
        procs = _daemon_running_processes(fresh=fresh)
    if "xray-core" in procs:
        from providers import keys  # noqa: PLC0415 — providers share the v2 native slot

        for kind in ("ss", "vless"):
            state = keys._read_keeper_state(keys._kind_meta(kind)[2])
            if (
                state
                and state.get("kind") == kind
                and ownership.owns_native(state, interface=keys._kind_meta(kind)[1])
            ):
                procs = [p for p in procs if p != "xray-core"]
                break
    return [p for p in procs if not p.startswith((KEYS_PROCESS_PREFIX, PING_PROCESS_PREFIX))]


def _happ_interfaces() -> list[str]:
    pub = _pub()
    remote = pub._happ_interfaces
    if remote is not _happ_interfaces:
        return remote()
    code, out = _run(["ip", "-o", "link", "show"])
    if code != 0:
        return []
    interfaces = []
    for line in out.splitlines():
        parts = line.split(":", 2)
        if len(parts) >= 2 and parts[1].strip().startswith(IFACE_PREFIX):
            interfaces.append(parts[1].strip())
    return interfaces


def _gui_running() -> bool:
    pub = _pub()
    remote = pub._gui_running
    if remote is not _gui_running:
        return remote()
    for name in ("happ", "Happ"):
        code, _ = _run(["pgrep", "-x", name])
        if code == 0:
            return True
    return False


def _last_server_name() -> str | None:
    """Name of the last used server, as remembered by the Happ GUI."""
    pub = _pub()
    remote = pub._last_server_name
    if remote is not _last_server_name:
        return remote()
    try:
        for line in GUI_CONFIG.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("lastServerName="):
                name = line.split("=", 1)[1].strip()
                return name or None
    except OSError:
        pass
    return None


def _routing_asset_dir() -> Path | None:
    """Directory with geoip/geosite data passed as XRAY_LOCATION_ASSET."""
    try:
        for geo in sorted(ROUTING_DIR.glob("*/*/geoip.dat")):
            return geo.parent
    except OSError:
        pass
    return None


XRAY_TEST_TIMEOUT = 10  # seconds; a real check takes ~40 ms
XRAY_ERROR_PREFIX = "main: failed to load config files: [stdin:] > "
XRAY_ERROR_MAXLEN = 240  # readable in a notification bubble


def xray_config_error(cfg: dict, asset_dir: Path | None) -> str | None:
    """xray's own reason for rejecting `cfg`, or None if it loads.

    happd acks "started" as soon as it spawns xray — before xray has even
    parsed its config — so a config the bundled xray no longer accepts
    (Happ 4.5.2's xray 26.x dropped outbound "proxySettings") used to look
    like a successful connect with no tunnel. `xray run -test` reads the
    config from stdin (keys never touch disk) and needs no root. A check
    that can't run at all (missing binary, hang) returns None: that is not
    a config error, and happd will report it on start."""
    pub = _pub()
    remote = pub.xray_config_error
    if remote is not xray_config_error:
        return remote(cfg, asset_dir)
    env = {**os.environ}
    if asset_dir:
        env["XRAY_LOCATION_ASSET"] = str(asset_dir)
    try:
        result = pub.subprocess.run(
            [str(pub.XRAY_BIN), "run", "-test", "-c", "stdin:"],
            input=json.dumps(cfg),
            capture_output=True,
            text=True,
            env=env,
            timeout=XRAY_TEST_TIMEOUT,
            check=False,
        )
    except OSError, pub.subprocess.TimeoutExpired:
        return None
    if result.returncode == 0:
        return None
    lines = (result.stdout + result.stderr).strip().splitlines()
    # not simply lines[-1]: xray's async logger can flush its "[Info] Reading
    # config" line after "Failed to start", which hid real config errors
    reason = next(
        (line for line in reversed(lines) if XRAY_ERROR_PREFIX in line),
        lines[-1] if lines else "",
    )
    if XRAY_ERROR_PREFIX not in reason:
        # failed only after the config loaded: older xray (26.3.x) `-test`
        # also creates the server, i.e. opens the TUN device, which fails
        # unprivileged — the config itself is fine, happd (root) will cope
        logutil.log(f"xray -test failed after loading the config (ignored): {reason}")
        return None
    reason = reason.removeprefix("Failed to start: ").removeprefix(XRAY_ERROR_PREFIX)
    return reason[:XRAY_ERROR_MAXLEN]


def notify_failure(title: str, message: str) -> None:
    """Critical desktop notification from a detached keeper — by the time a
    running tunnel dies the menu that started it is long gone, so nothing
    else would ever tell the user. Text is cleaned by notifyutil: it carries
    server names from subscriptions/keys and xray/happd output."""
    notifyutil.send(title, message, urgent=True)


def _tun_interface_name(xray_config: dict) -> str | None:
    for inbound in xray_config.get("inbounds", []):
        if inbound.get("protocol") == "tun":
            return inbound.get("settings", {}).get("name")
    return None


# ── Headless connect via a long-lived keeper session ─────────────────────────

KEEPER_STATE = Path.home() / ".local/state/vpn-manager/happ-keeper.json"


def _write_keeper_state(state: dict) -> None:
    with contextlib.suppress(OSError):
        fsutil.write_json_atomic(_pub().KEEPER_STATE, state)


def app_owns_connection() -> bool:
    """For an active Happ connection: True when no live plugin keeper owns
    it — the Happ app started it. The plugin doesn't manage those (its
    xray has no kill switch mark, no DNS routing of ours); the panel says
    so instead of passing it off as its own."""
    state = _read_keeper_state()
    if state and state.get("protocol") == "v2":
        return not ownership.owns_native(state)
    pid = state.get("pid") if state else None
    if not isinstance(pid, int) or pid <= 0:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False  # alive, someone else's uid — not the app's either
    return False


def app_connected() -> bool:
    """The open Happ app holds a tunnel: a connect must leave it alone. Its
    xray runs under the same happd id as ours, so taking it over makes the
    app restart its own and knock ours out, back and forth. With the app
    closed, a tunnel without a keeper is a leftover the plugin may replace."""
    return bool(_happ_processes(fresh=True)) and app_owns_connection() and _gui_running()


def _read_keeper_state() -> dict | None:
    pub = _pub()
    remote = pub._read_keeper_state
    if remote is not _read_keeper_state:
        return remote()
    try:
        data = json.loads(pub.KEEPER_STATE.read_text())
    except OSError, json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _write_own_keeper_state(state: dict) -> None:
    """Write keeper state only while no other keeper owns the state file.

    On a server switch a stale keeper can exit (or fail) after a new keeper
    already wrote its own state — it must not clobber the newer keeper's
    "connected" with its own "exited"/"error". Ownership is the keeper pid
    recorded in the state; a file without a pid predates this scheme and is
    freely replaceable. (Read-check-write is not atomic; the window is a
    menu-action timescale race, acceptable here.)"""
    pub = _pub()
    if state.get("protocol") == "v2":
        ownership.write_owned(pub.KEEPER_STATE, state)
        return
    current = pub._read_keeper_state()
    if current is not None and current.get("pid", state["pid"]) != state["pid"]:
        return
    pub._write_keeper_state(state)


def _v2_selected() -> bool:
    # A present but invalid v2 endpoint must never permit a legacy stop.
    try:
        _pub().HAPPD_V2_SOCK.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def _open_session() -> socket.socket:
    pub = _pub()
    return ipc.open_session(
        pub.HAPPD_SOCK, pub.HAPPD_V2_SOCK, observer=False, timeout=pub.SOCKET_TIMEOUT
    )


def _send_frame(sock: socket.socket, frame: dict) -> None:
    ipc.send_frame(sock, frame)


def _iface_exists(name: str) -> bool:
    return Path(f"/sys/class/net/{name}").exists()


def _recv_frame(sock: socket.socket) -> dict | None:
    """One framed JSON message; None on malformed payload. Raises OSError/
    socket.timeout on connection problems."""
    try:
        return ipc.read_frame(sock, time.monotonic() + (sock.gettimeout() or SOCKET_TIMEOUT))
    except ipc.JSONFrameError:
        return None


def start_xray(
    sock,
    process_id: str,
    config: dict,
    request_id: str,
    asset_dir: Path | None,
    *,
    hooks=None,
    owns_state=None,
) -> str:
    """Keep shim hooks and legacy frames; v2 accepts only a fixed managed provider."""
    hooks = hooks or _pub()
    deadline = time.monotonic() + XRAY_TIMEOUT

    def request(frame: dict) -> dict:
        if v2 and owns_state is not None and not owns_state():
            raise OSError("Happ keeper superseded before managed start")
        hooks._send_frame(sock, frame)
        while time.monotonic() < deadline:
            if v2 and owns_state is not None and not owns_state():
                raise OSError("Happ keeper superseded during managed start")
            sock.settimeout(min(SOCKET_TIMEOUT, max(0.001, deadline - time.monotonic())))
            try:
                reply = hooks._recv_frame(sock)
            except TimeoutError:
                continue
            if (
                v2
                and reply
                and reply.get("event") in ("finished", "stopped")
                and reply.get("process-id", "xray-core") == "xray-core"
            ):
                # A subsequent global list may describe another client's replacement.
                raise OSError("Happ managed Xray ended during startup")
            if reply and reply.get("request-id") == frame["request-id"] and "event" not in reply:
                return reply
        raise TimeoutError("no response from happd")

    v2 = getattr(sock, "protocol", "legacy") == "v2"
    if v2:
        current = request({"action": "list", "request-id": request_id + "-vacant"})
        if current.get("status") != "success" or any(
            p.get("running") and p.get("process-id") == "xray-core"
            for p in current.get("processes", [])
        ):
            raise OSError("Happ already owns xray-core; disconnect it in its owning app first")
        staged = False
        if asset_dir:
            for asset in ("geoip", "geosite"):
                path = asset_dir / f"{asset}.dat"
                if not path.exists():
                    continue
                size = path.stat().st_size
                if not 0 < size <= 64 * 1024 * 1024:
                    raise OSError("Happ routing asset is empty or too large")
                with path.open("rb") as source:
                    offset = 0
                    while offset < size:
                        # v2 caps base64 at 256 KiB, hence at most 192 KiB decoded.
                        chunk = source.read(min(192 * 1024, size - offset))
                        if not chunk:
                            raise OSError("Happ routing asset changed during transfer")
                        reply = request(
                            {
                                "action": "stage-xray-geo",
                                "asset": asset,
                                "offset": offset,
                                "length": size,
                                "data": base64.b64encode(chunk).decode(),
                                "request-id": f"{request_id}-{asset}-{offset}",
                            }
                        )
                        if reply.get("status") != "success":
                            raise OSError("Happ refused routing asset transfer")
                        offset += len(chunk)
                staged = True
        params: dict = {
            "action": "start-managed",
            "provider": "xray-core",
            "config": config,
            "request-id": request_id,
        }
        if staged:
            # shortcut: happd has no atomic vacant-slot start; cross-app races need upstream CAS.
            current = request({"action": "list", "request-id": request_id + "-ready"})
            if current.get("status") != "success" or any(
                p.get("running") and p.get("process-id") == "xray-core"
                for p in current.get("processes", [])
            ):
                raise OSError("Happ xray-core was taken by another client during setup")
            params["staged-geo"] = True
    else:
        params = {
            "action": "start",
            "arguments": [],
            "executable": str(hooks.XRAY_BIN),
            "process-id": process_id,
            "request-id": request_id,
            "stdin-data": json.dumps(config),
        }
        if asset_dir:
            params["environment"] = {"XRAY_LOCATION_ASSET": str(asset_dir)}
    reply = request(params)
    if reply.get("status") not in ("started", "success"):
        raise OSError(
            "Happ refused managed Xray start"
            if v2
            else reply.get("error", "happd refused Xray start")
        )
    if v2:
        identity = request({"action": "list", "request-id": request_id + "-identity"})
        pid = next(
            (
                p.get("pid")
                for p in identity.get("processes", [])
                if p.get("process-id") == "xray-core" and p.get("running")
            ),
            None,
        )
        if type(pid) is not int or pid <= 0:
            raise OSError("Happ did not report the managed Xray process identity")
        sock.native_pid = pid
        return "xray-core"
    return process_id


SIGTERM_EXIT = "15"  # happd's "finished" data for a process it was asked to stop


def _hold_session(
    sock, iface: str | None, process_id: str, owns_state, iface_exists=None
) -> tuple[str, bool]:
    """Wait on a keeper's happd session until its tunnel ends; returns
    (reason, died). died=True only for an unexpected xray death — the one
    case worth re-arming. A requested stop is never fought.

    happd 4.5.2 changed the protocol: no {"event": "stopped"} any more, a
    stop now reads {"event": "error", "data": "Process crashed"} then
    {"event": "finished", "data": "15"} (SIGTERM), and a start under the
    same process id silently replaces the old process — its owner gets no
    event at all, and the new xray recreates the same TUN name. So
    ownership of the keeper state file is checked on every idle tick: a
    newer keeper (server switch) or a disconnect (state unlinked) ends this
    one whatever happd says."""
    pub = _pub()
    iface_exists = iface_exists or pub._iface_exists
    v2 = getattr(sock, "protocol", "legacy") == "v2"
    heartbeat_at = time.monotonic() + 10
    while True:
        if v2:
            if not owns_state():
                return "superseded (state owned by another keeper)", False
            if time.monotonic() >= heartbeat_at:
                pub._send_frame(sock, {"action": "heartbeat"})
                heartbeat_at = time.monotonic() + 10
            sock.settimeout(1)
        try:
            frame = pub._recv_frame(sock)
        except TimeoutError:
            if not owns_state():
                return "superseded (state owned by another keeper)", False
            if iface and not iface_exists(iface):
                return f"iface {iface} gone", True
            continue
        if not frame or frame.get("process-id", process_id) != process_id:
            continue
        event = frame.get("event")
        if event == "stopped":  # happd < 4.5.2
            return "happd sent stopped", False
        if event == "finished":
            if str(frame.get("data")) == SIGTERM_EXIT or (v2 and str(frame.get("data")) == "0"):
                return "xray stopped on request (SIGTERM)", False
            return f"xray exited on its own ({frame.get('data')})", True


def _owns_keeper_state() -> bool:
    current = _read_keeper_state()
    return current is not None and current.get("pid") == os.getpid()


def run_keeper(server_name: str | None = None, provider_id: str | None = None) -> None:
    """Long-lived happd session that owns the xray process.

    happd reaps managed processes when the starting client disconnects, so
    this process sends the "start" frame and then holds the socket open,
    monitoring daemon events, until the tunnel goes away (user disconnect,
    daemon restart). Progress is reported via KEEPER_STATE; the menu action
    polls that file for the outcome. provider_id (the subscription the
    menu picked the server from) disambiguates same-named servers across
    subscriptions and is recorded in the state for connections().
    """
    pub = _pub()
    logutil.log(f"keeper: starting ({server_name or 'last server'})")
    state: dict = {"status": "connecting", "pid": os.getpid()}
    if _v2_selected() or os.environ.get(ownership.CLAIM_ENV) == "1":
        state.update(protocol="v2", keeper_start=ownership.process_start(os.getpid()))
        if not ownership.claim(pub.KEEPER_STATE, state):
            return  # cancelled/replaced even before our first claim
    else:
        pub._write_keeper_state(state)  # retain legacy first-claim behavior
    try:
        cfg = happmeta.resolve_config(
            server_name or (_last_server_name() or ""),
            allow_fetch=False,  # cache-only like the list it came from: a fetch blocks for minutes
            provider_id=provider_id,
            tunnel_dns=_pub().config.load_config().dns_mode == "tunnel",
        )
        if cfg is None:
            state.update(status="error", message="no config for this server")
            pub._write_own_keeper_state(state)
            return

        iface = _tun_interface_name(cfg)
        if reason := pub.xray_config_error(cfg, pub._routing_asset_dir()):
            logutil.log(f"keeper: xray rejected the config: {reason}")
            state.update(status="error", message=f"xray rejected the config: {reason}")
            pub._write_own_keeper_state(state)
            return

        # happd occasionally kills the managed xray without telling us (observed
        # after ~1-9 min, no journal trace). Re-arm the start a few times on an
        # unexpected tunnel death — but never on "happd sent stopped": that is
        # the user's own disconnect and must not be fought.
        max_attempts = 3
        backoff = 3.0
        attempts = 0
        exit_reason = "unknown"
        while True:
            attempts += 1
            sock = pub._open_session()
            try:
                request_id = f"wm-{pub.time.time_ns()}"
                if getattr(sock, "protocol", "legacy") == "v2":
                    state["protocol"] = "v2"
                native_id = start_xray(
                    sock,
                    "xray-core",
                    cfg,
                    request_id,
                    pub._routing_asset_dir(),
                    hooks=pub,
                    owns_state=_owns_keeper_state,
                )
                if state.get("protocol") == "v2":
                    ownership.bind(sock, state, iface, _owns_keeper_state)
                state.update(status="connected", server=cfg.get("remarks"), provider_id=provider_id)
                pub._write_own_keeper_state(state)
                logutil.log(
                    f"keeper: connected ({state['server']})"
                    + (f", re-arm {attempts}/{max_attempts}" if attempts > 1 else "")
                )

                # Hold the session open; exit when the tunnel disappears.
                sock.settimeout(15)
                exit_reason, died = pub._hold_session(sock, iface, native_id, _owns_keeper_state)
            finally:
                sock.close()
            logutil.log(f"keeper: tunnel ended: {exit_reason}")
            if not died:
                break
            if attempts >= max_attempts:
                pub.notify_failure(
                    "Happ — tunnel lost",
                    f"{state.get('server') or 'Happ'}: xray kept dying, gave up after "
                    f"{attempts} attempts — see vpn-manager.log / journalctl -u happd",
                )
                break
            if state.get("protocol") == "v2":
                state["status"] = "connecting"  # switch teardown must see a sleeping re-arm
                pub._write_own_keeper_state(state)
            logutil.log(f"keeper: xray died unexpectedly, re-arming in {backoff:.0f}s")
            pub.time.sleep(backoff)
            backoff = min(backoff * 3, 30)
            current = pub._read_keeper_state()
            if current is None or current.get("pid") != os.getpid():
                # a disconnect/new keeper removed or replaced the state file
                # while we slept — this keeper no longer owns the session
                logutil.log("keeper: ownership lost, aborting re-arm")
                break
    except (OSError, ConnectionError) as e:
        logutil.log(f"keeper: session error: {e}")
        if state.get("status") == "connecting":
            state.update(status="error", message=str(e))
            pub._write_own_keeper_state(state)
    except Exception as e:  # noqa: BLE001 - always record keeper failures
        logutil.log(f"keeper: unexpected error: {e}")
        state.update(status="error", message=str(e))
        pub._write_own_keeper_state(state)
    finally:
        state.update(status="exited")
        pub._write_own_keeper_state(state)
        logutil.log("keeper: exited")


def _happ_active_identity() -> tuple[str | None, str | None]:
    state = _read_keeper_state()
    active_name = active_sub = None
    if state and state.get("status") == "connected":
        active_name = state.get("server")
        active_sub = state.get("provider_id")
    if not active_name and _gui_running():
        active_name = _last_server_name()
    return active_name, active_sub


class HappProvider(VPNProvider):
    ping_supported = True

    @property
    def name(self) -> str:
        return "Happ"

    def active_connections(self) -> list[VPNConnection]:
        interfaces = _happ_interfaces()
        processes = _happ_processes()
        if not (interfaces or processes):
            return []
        happmeta.request_subscription_update()
        active_name, active_sub = _happ_active_identity()
        iface = interfaces[0] if interfaces else None
        if not active_name:
            return [
                VPNConnection(
                    name="Happ",
                    provider=self.name,
                    active=True,
                    interface=iface,
                )
            ]
        matched: dict | None = None
        if active_sub:
            from happ.servers import servers_from_cached_subscription  # noqa: PLC0415

            matched = happmeta.match_server(
                active_name, servers_from_cached_subscription(active_sub), active_sub
            )
        if matched is None:
            # Happ GUI tunnels often have no keeper provider_id — still need every cache.
            matched = happmeta.match_server(
                active_name, happmeta.all_servers(allow_fetch=False), active_sub
            )
        if matched is None:
            return [
                VPNConnection(
                    name="Happ",
                    provider=self.name,
                    active=True,
                    interface=iface,
                )
            ]
        return [
            VPNConnection(
                name=matched["name"],
                provider=self.name,
                active=True,
                interface=iface,
                subscription_id=matched["provider_id"],
                subscription_name=matched["provider_name"],
            )
        ]

    def connections(self) -> list[VPNConnection]:
        interfaces = _happ_interfaces()
        processes = _happ_processes()
        is_active = bool(interfaces or processes)

        # Full server list from provider subscriptions (+ captured extras).
        # Cache-only on this hot path: --status runs every 3 s and must never
        # block on the network; a background worker refreshes stale caches.
        happmeta.request_subscription_update()
        servers = happmeta.all_servers(allow_fetch=False)
        if not servers:
            return [
                VPNConnection(
                    name=_last_server_name() or "Happ",
                    provider=self.name,
                    active=is_active,
                    interface=interfaces[0] if interfaces else None,
                )
            ]

        active_name, active_sub = _happ_active_identity() if is_active else (None, None)

        # Exact match, or the unique substring match (GUI names can lack
        # the emoji prefix); ambiguous prefixes mark nothing.
        matched = happmeta.match_server(active_name, servers, active_sub) if active_name else None
        conns = []
        if is_active and matched is None:
            # up, but not ours to name: a neutral row — never a real server
            # the "↻" reconnect row would then switch to
            conns.append(
                VPNConnection(
                    name="Happ",
                    provider=self.name,
                    active=True,
                    interface=interfaces[0] if interfaces else None,
                )
            )
        for server in servers:
            conn_active = server is matched  # identity, not name: names clash across subs
            conns.append(
                VPNConnection(
                    name=server["name"],
                    provider=self.name,
                    active=conn_active,
                    interface=interfaces[0] if conn_active and interfaces else None,
                    subscription_id=server["provider_id"],
                    subscription_name=server["provider_name"],
                )
            )
        return conns

    @staticmethod
    def _connection_name(interfaces: list[str], processes: list[str]) -> str:
        """Prefer the server name from the keeper state / Happ GUI."""
        state = _read_keeper_state()
        if state and state.get("status") == "connected" and state.get("server"):
            return state["server"]
        if name := _last_server_name():
            return name
        if interfaces:
            return interfaces[0].removeprefix(IFACE_PREFIX)
        if processes:
            return processes[0].removeprefix("happ-")
        return "Happ"

    def connect(self, connection: VPNConnection) -> ActionResult:
        # Headless connect works even while the GUI is running: the GUI just
        # observes the same happd state. Configs come from the provider
        # subscription (merged like the GUI does) or from captures.
        sub_id = connection.subscription_id
        # cache-only: a stale subscription's fetch (up to 30 s each) must never hold a click
        cfg = happmeta.resolve_config(connection.name, allow_fetch=False, provider_id=sub_id)
        headless_error = None
        if cfg is not None:
            try:
                self._stop_running()  # switch servers if something else is up
                result = self._headless_connect(cfg.get("remarks") or connection.name, sub_id)
            except OSError as error:
                return ActionResult(False, str(error))
            if result.success:
                return result
            headless_error = result.message
            logutil.log(f"happ headless connect failed: {result.message}")

        # the plugin never starts the Happ app: either the plugin or the app
        # owns the connection (a GUI fallback launched it here once)
        if cfg is None:
            return ActionResult(
                success=False,
                message=f"No config for {connection.name} — refresh the subscriptions",
            )
        return ActionResult(success=False, message=f"Headless connect failed: {headless_error}")

    def _stop_running(self) -> None:
        """Stop managed processes and wait for the tunnel to come down
        (used when switching servers)."""
        pub = _pub()
        if _v2_selected():
            result = ownership.stop_owned(pub.KEEPER_STATE)
            if not result.success and _happ_processes(fresh=True):
                raise OSError(result.message)
            pub._invalidate_procs_cache()
            return
        processes = _happ_processes(fresh=True)
        if not processes:
            return
        for process_id in processes:
            pub._daemon_request("stop", **{"process-id": process_id})
        pub._invalidate_procs_cache()
        deadline = pub.time.time() + 5
        while pub.time.time() < deadline:
            if not _happ_interfaces():
                return
            pub.time.sleep(0.3)

    def _headless_connect(self, server_name: str, provider_id: str | None = None) -> ActionResult:
        """Spawn the keeper process and wait for its verdict.

        The keeper allows 20 s for happd's start ack before it reports an
        error, so poll a while longer (25 s) before giving up ourselves."""
        pub = _pub()
        manager = Path(__file__).resolve().parent.parent.parent / "vpn_manager.py"
        cmd = [sys.executable, str(manager), "--happ-keeper", server_name]
        if provider_id:
            cmd.append(provider_id)
        if _v2_selected():
            keeper = ownership.spawn_keeper(pub.KEEPER_STATE, cmd, pub.subprocess.Popen)
        else:
            pub.KEEPER_STATE.unlink(missing_ok=True)
            keeper = pub.subprocess.Popen(
                cmd,
                stdout=pub.subprocess.DEVNULL,
                stderr=pub.subprocess.DEVNULL,
                start_new_session=True,
            )
        deadline = pub.time.time() + 25  # happd can be slow to ack
        try:
            return self._await_keeper(deadline, keeper.pid)
        finally:
            pub._invalidate_procs_cache()

    def _await_keeper(self, deadline: float, pid: int) -> ActionResult:
        pub = _pub()
        while pub.time.time() < deadline:
            state = pub._read_keeper_state()
            # only our keeper's verdict: the keeper a switch replaced can write
            # its "exited" into the just-unlinked file before ours claims it
            if state and state.get("pid") == pid:
                if state.get("status") == "connected":
                    return ActionResult(True, f"Connected: {state.get('server', 'Happ')}")
                if state.get("status") == "error":
                    return ActionResult(False, state.get("message", "keeper error"))
                if state.get("status") == "exited":
                    return ActionResult(
                        False, state.get("message", "keeper exited before connecting — see log")
                    )
            pub.time.sleep(0.2)
        return ActionResult(False, "keeper timeout — see log")

    def disconnect(self, connection: VPNConnection) -> ActionResult:
        # Unlinking KEEPER_STATE (all branches) aborts a keeper that is
        # sleeping between re-arm attempts — do it FIRST so even a failed
        # stop cannot leave a sleeping keeper behind to resurrect.
        pub = _pub()
        if _v2_selected() or (pub._read_keeper_state() or {}).get("protocol") == "v2":
            result = ownership.stop_owned(pub.KEEPER_STATE)
            pub._invalidate_procs_cache()
            return result
        pub.KEEPER_STATE.unlink(missing_ok=True)
        processes = _happ_processes(fresh=True)
        if not processes:
            return ActionResult(success=False, message="Happ is not connected")

        stopped = []
        pub._invalidate_procs_cache()
        for process_id in processes:
            resp = pub._daemon_request("stop", **{"process-id": process_id})
            if resp and resp.get("status") in ("stopping", "success"):
                stopped.append(process_id)
            else:
                error = resp.get("error", "no response") if resp else "happd unreachable"
                return ActionResult(
                    success=False,
                    message=f"Failed to stop {process_id}: {error}",
                )

        return ActionResult(success=True, message=f"Disconnected: {', '.join(stopped)}")

    def import_config(self, path: str) -> ActionResult:
        return ActionResult(
            success=False,
            message="Happ does not support config import — manage subscriptions in the Happ app",
        )
