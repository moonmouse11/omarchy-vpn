"""V2 owns an exact keeper/process/interface generation, never a bare slot."""

import json
import os

import pytest

from providers.happd import ownership


def test_zombie_process_does_not_block_disconnect(monkeypatch):
    monkeypatch.setattr(
        ownership.Path, "read_text", lambda path: "123 (xray) Z" + " 0" * 18 + " 456"
    )
    assert ownership.process_start(123) is None


def test_exact_live_identity_is_required(monkeypatch):
    state = {
        "protocol": "v2",
        "status": "connected",
        "pid": 111,
        "keeper_start": "a",
        "native_pid": 222,
        "native_start": "b",
        "claim": ["keys-vless-tun0", 7, "boot"],
    }
    monkeypatch.setattr(ownership, "process_start", {111: "a", 222: "b"}.get)
    monkeypatch.setattr(ownership.interfaceclaims, "_identity", lambda iface: (iface, 7, "boot"))
    from providers import happ

    monkeypatch.setattr(
        happ,
        "_daemon_request",
        lambda *args: {
            "status": "success",
            "processes": [{"process-id": "xray-core", "pid": 222, "running": True}],
        },
    )
    assert ownership.owns_native(state, interface="keys-vless-tun0")
    assert not ownership.owns_native(state, interface="keys-ss-tun0")
    state["native_pid"] = 333
    assert not ownership.owns_native(state)


def test_removed_state_cannot_be_recreated_by_old_keeper(tmp_path):
    path = tmp_path / "state"
    state = {"pid": os.getpid(), "protocol": "v2", "status": "exited"}
    ownership.write_owned(path, state)
    assert not path.exists()


def test_replaced_state_is_not_overwritten(tmp_path):
    path = tmp_path / "state"
    path.write_text(json.dumps({"pid": 999999}))
    ownership.write_owned(path, {"pid": os.getpid(), "protocol": "v2"})
    assert json.loads(path.read_text())["pid"] == 999999


def test_connecting_keeper_can_be_cancelled_without_native_slot_stop(tmp_path, monkeypatch):
    path = tmp_path / "state"
    path.write_text(
        json.dumps({"protocol": "v2", "pid": 123, "keeper_start": "start", "status": "connecting"})
    )
    monkeypatch.setattr(ownership, "keeper_alive", lambda state: path.exists())
    monkeypatch.setattr(ownership, "generation_alive", lambda state: False)
    from providers import happ

    monkeypatch.setattr(
        happ, "_daemon_request", lambda action: {"status": "success", "processes": []}
    )
    result = ownership.stop_owned(path)
    assert result.success
    assert not path.exists()


def test_switch_cancels_only_verified_pending_keepers(tmp_path, monkeypatch):
    from providers import happ, keys
    from providers.common.types import ActionResult

    path = tmp_path / "happ"
    path.write_text(
        json.dumps(
            {
                "protocol": "v2",
                "status": "connecting",
                "pid": os.getpid(),
                "keeper_start": ownership.process_start(os.getpid()),
            }
        )
    )
    monkeypatch.setattr(happ, "KEEPER_STATE", path)
    monkeypatch.setattr(keys, "KEEPER_STATE_DIR", tmp_path)
    calls = []

    def stop(path, **kwargs):
        calls.append(path)
        return ActionResult(True, "Disconnected")

    monkeypatch.setattr(ownership, "stop_owned", stop)
    assert len(ownership.cancel_pending()) == 1
    assert calls == [path]


def test_stale_owner_refuses_without_unlink_or_stop(tmp_path, monkeypatch):
    path = tmp_path / "state"
    path.write_text(json.dumps({"protocol": "v2", "pid": 999999}))
    monkeypatch.setattr(ownership, "owns_native", lambda state, **kwargs: False)
    result = ownership.stop_owned(path)
    assert not result.success
    assert path.exists()


def test_owned_disconnect_only_removes_own_state(tmp_path, monkeypatch):
    path = tmp_path / "state"
    path.write_text(json.dumps({"protocol": "v2", "pid": 123, "status": "connected"}))
    monkeypatch.setattr(ownership, "owns_native", lambda state, **kwargs: True)
    monkeypatch.setattr(ownership, "generation_alive", lambda state: path.exists())
    result = ownership.stop_owned(path)
    assert result.success
    assert not path.exists()


@pytest.mark.parametrize("field", ["native_pid", "keeper_start", "native_start", "claim", "pid"])
def test_incomplete_generation_cannot_authorize_stop(field):
    state = {
        "protocol": "v2",
        "status": "connected",
        "pid": os.getpid(),
        "keeper_start": ownership.process_start(os.getpid()),
        "native_pid": os.getpid(),
        "native_start": ownership.process_start(os.getpid()),
        "claim": ["happ-xray", 1, "boot"],
    }
    del state[field]
    assert not ownership.owns_native(state)
