"""V2 first claims require the parent's still-current authorization."""

import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import fsutil
from providers import happ, keys
from providers.base import ActionResult
from providers.happd import happ as happ_impl
from providers.happd import ownership

# conftest mocks the shared subprocess module during tests; this probe must really exec.
_REAL_POPEN = subprocess.Popen


def test_real_process_authorization_cancel_and_supersession():
    root = Path(__file__).resolve().parents[1]
    with _REAL_POPEN(
        [sys.executable, str(root / "tests" / "happ_v2_handoff_probe.py")],
        env={
            **os.environ,
            "OMARCHY_VPN_DISPOSABLE_HAPP_PROBE": "1",
            "PYTHONPATH": str(root / "src"),
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=40)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
            raise
        assert process.returncode == 0, stderr
    assert json.loads(stdout) == {
        "publication": True,
        "cancelled": True,
        "superseded": True,
        "parent_interrupted": True,
    }


@pytest.fixture
def handoff(tmp_path, monkeypatch):
    monkeypatch.setattr(happ, "KEEPER_STATE", tmp_path / "happ.json")
    monkeypatch.setattr(keys, "KEEPER_STATE_DIR", tmp_path)
    monkeypatch.setattr(happ_impl, "_v2_selected", lambda: True)
    monkeypatch.setattr(happ_impl.logutil, "log", lambda *args: None)
    monkeypatch.setattr(happ_impl.happmeta, "resolve_config", lambda *args, **kwargs: None)
    monkeypatch.setattr(keys, "_load_servers", list)
    monkeypatch.setattr(ownership, "process_start", {os.getpid(): "old", 222: "new"}.get)


def keeper_path(kind):
    return happ.KEEPER_STATE if kind == "happ" else keys._kind_meta(kind)[2]


@pytest.mark.parametrize("kind", ["happ", "ss", "vless"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_first_claim_cannot_replace_newer_or_recreate_cancelled_state(handoff, kind, cancelled):
    path = keeper_path(kind)
    newer = {"protocol": "v2", "pid": 222, "keeper_start": "new", "status": "connecting"}
    if not cancelled:
        fsutil.write_json_atomic(path, newer)
    if kind == "happ":
        happ.run_keeper("old")
    else:
        keys.run_keeper(kind, "old")
    if cancelled:
        assert not path.exists()
    else:
        assert ownership.read(path) == newer


@pytest.mark.parametrize("kind", ["happ", "ss", "vless"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_config_failure_after_claim_cannot_restore_superseded_state(
    handoff, monkeypatch, kind, cancelled
):
    path = keeper_path(kind)
    fsutil.write_json_atomic(
        path, {"protocol": "v2", "status": "connecting", "pid": os.getpid(), "keeper_start": "old"}
    )
    newer = {"protocol": "v2", "status": "connecting", "pid": 222, "keeper_start": "new"}

    def supersede(*args, **kwargs):
        if cancelled:
            path.unlink()
        else:
            fsutil.write_json_atomic(path, newer)
        return None if kind == "happ" else []

    monkeypatch.setattr(happ_impl.happmeta, "resolve_config", supersede)
    monkeypatch.setattr(keys, "_load_servers", supersede)
    if kind == "happ":
        happ.run_keeper("old")
    else:
        keys.run_keeper(kind, "old")
    assert ownership.read(path) == (None if cancelled else newer)


@pytest.mark.parametrize("kind", ["happ", "ss", "vless"])
def test_parent_authorizes_child_before_awaiting_verdict_under_same_lock(
    handoff, monkeypatch, kind
):
    path = keeper_path(kind)
    pub = happ if kind == "happ" else keys
    provider = happ.HappProvider() if kind == "happ" else keys.KeysProvider(kind)
    observed = {}

    def spawn(argv, **kwargs):
        fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                observed["locked"] = True
            else:
                observed["locked"] = False
        finally:
            os.close(fd)
        observed["env"] = kwargs.get("env", {})
        return SimpleNamespace(pid=222)

    def await_verdict(*args):
        state = ownership.read(path)
        assert state and state["pid"] == 222 and state["keeper_start"] == "new"
        assert state["protocol"] == "v2" and state["status"] == "connecting"
        assert observed["locked"]
        assert observed["env"].get("OMARCHY_VPN_KEEPER_V2") == "1"
        if kind != "happ":
            assert state["kind"] == kind and state["interface"] == keys.IFACES[kind]
        return ActionResult(True, "authorized")

    monkeypatch.setattr(pub.subprocess, "Popen", spawn)
    monkeypatch.setattr(provider, "_await_keeper", await_verdict)
    assert provider._headless_connect("synthetic-id").success


@pytest.mark.parametrize("kind", ["happ", "ss", "vless"])
def test_cancelled_fenced_child_cannot_fall_back_to_legacy_if_endpoint_disappears(
    handoff, monkeypatch, kind
):
    monkeypatch.setattr(happ_impl, "_v2_selected", lambda: False)
    monkeypatch.setenv("OMARCHY_VPN_KEEPER_V2", "1")
    if kind == "happ":
        happ.run_keeper("old")
    else:
        keys.run_keeper(kind, "old")
    assert not keeper_path(kind).exists()


def test_initial_authorization_requires_exact_process_generation(tmp_path, monkeypatch):
    path = tmp_path / "state"
    authorized = {"protocol": "v2", "pid": 222, "keeper_start": "new", "status": "connecting"}
    fsutil.write_json_atomic(path, authorized)
    monkeypatch.setattr(ownership, "process_start", lambda pid: "new")
    stale = {**authorized, "keeper_start": "old"}
    assert not ownership.claim(path, stale)
    assert ownership.read(path) == authorized
    assert ownership.claim(path, authorized)
    assert ownership.read(path) == authorized
