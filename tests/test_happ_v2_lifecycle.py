"""Managed v2 starts and keeper lifetime; no host daemon connections."""

import json
import os
import struct

import pytest
from test_happ import FakeSock, _frame

import fsutil
from providers import happ, keys
from providers.happd import happ as impl


@pytest.fixture(autouse=True)
def isolated_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(happ, "HAPPD_V2_SOCK", tmp_path / "v2")
    monkeypatch.setattr(happ, "HAPPD_SOCK", tmp_path / "legacy")


def frames(sock):
    raw, result = sock.sent, []
    while raw:
        size = struct.unpack(">I", raw[:4])[0]
        result.append(json.loads(raw[4 : 4 + size]))
        raw = raw[4 + size :]
    return result


def managed_socket(reply="started"):
    sock = FakeSock(
        _frame({"request-id": "start-vacant", "status": "success", "processes": []})
        + _frame({"request-id": "start", "status": reply})
        + _frame(
            {
                "request-id": "start-identity",
                "status": "success",
                "processes": [{"process-id": "xray-core", "pid": 4321, "running": True}],
            }
        )
    )
    sock.protocol = "v2"
    return sock


def test_managed_keys_start_uses_fixed_provider_no_arbitrary_executable():
    sock = managed_socket()
    native = impl.start_xray(sock, "xray-keys-vless", {"inbounds": []}, "start", None)
    assert native == "xray-core"
    assert sock.native_pid == 4321
    assert frames(sock)[1] == {
        "action": "start-managed",
        "provider": "xray-core",
        "config": {"inbounds": []},
        "request-id": "start",
    }


def test_geo_chunks_respect_daemon_encoded_and_decoded_limits(tmp_path):
    (tmp_path / "geoip.dat").write_bytes(b"z" * (384 * 1024))
    sock = managed_socket()
    sock._in = b"".join(
        _frame(reply)
        for reply in [
            {"request-id": "geo-vacant", "status": "success", "processes": []},
            {"request-id": "geo-geoip-0", "status": "success"},
            {"request-id": "geo-geoip-196608", "status": "success"},
            {"request-id": "geo-ready", "status": "success", "processes": []},
            {"request-id": "geo", "status": "started"},
            {
                "request-id": "geo-identity",
                "status": "success",
                "processes": [{"pid": 4321, "running": True, "process-id": "xray-core"}],
            },
        ]
    )
    assert impl.start_xray(sock, "xray-core", {}, "geo", tmp_path) == "xray-core"
    transfers = [f for f in frames(sock) if f["action"] == "stage-xray-geo"]
    assert [f["offset"] for f in transfers] == [0, 196608]
    assert all(len(f["data"]) <= 256 * 1024 for f in transfers)


def test_slot_taken_during_geo_transfer_refuses_start(tmp_path):
    (tmp_path / "geoip.dat").write_bytes(b"z")
    sock = managed_socket()
    sock._in = b"".join(
        _frame(reply)
        for reply in [
            {"request-id": "geo-vacant", "status": "success", "processes": []},
            {"request-id": "geo-geoip-0", "status": "success"},
            {
                "request-id": "geo-ready",
                "status": "success",
                "processes": [{"process-id": "xray-core", "running": True, "pid": 111}],
            },
        ]
    )
    with pytest.raises(OSError, match="another client"):
        impl.start_xray(sock, "xray-core", {}, "geo", tmp_path)
    assert all(f["action"] not in ("start-managed", "start", "stop") for f in frames(sock))


def test_managed_start_refusal_has_no_legacy_fallback():
    sock = managed_socket("refused")
    with pytest.raises(OSError, match="refused"):
        impl.start_xray(sock, "xray-core", {}, "start", None)
    assert [f["action"] for f in frames(sock)] == ["list", "start-managed"]


@pytest.mark.parametrize("before_ack", [False, True])
@pytest.mark.parametrize(
    "terminal",
    [
        {"event": "finished", "process-id": "xray-core", "data": "0"},
        {"event": "finished", "process-id": "xray-core", "data": "15"},
        {"event": "finished", "process-id": "xray-core", "data": "9"},
        {"event": "stopped", "process-id": "xray-core"},
    ],
)
def test_v2_terminal_during_start_cannot_adopt_replacement(terminal, before_ack):
    sock = managed_socket()
    replies = [
        {"request-id": "start-vacant", "status": "success", "processes": []},
        {"request-id": "start", "status": "started"},
        {
            "request-id": "start-identity",
            "status": "success",
            "processes": [{"process-id": "xray-core", "pid": 222, "running": True}],
        },
    ]
    replies.insert(1 if before_ack else 2, terminal)
    sock._in = b"".join(_frame(reply) for reply in replies)
    with pytest.raises(OSError, match="ended during startup"):
        impl.start_xray(sock, "xray-core", {}, "start", None, owns_state=lambda: True)
    assert not hasattr(sock, "native_pid")


@pytest.mark.parametrize(
    "event",
    [
        {"event": "stdout", "process-id": "xray-core", "data": "noise"},
        {"event": "stderr", "process-id": "xray-core", "data": "noise"},
        {"event": "started", "process-id": "xray-core"},
        {"event": "finished", "process-id": "another-process", "data": "15"},
    ],
)
def test_harmless_events_do_not_abort_v2_start(event):
    sock = managed_socket()
    sock._in = _frame(event) + sock._in
    assert impl.start_xray(sock, "xray-core", {}, "start", None) == "xray-core"
    assert sock.native_pid == 4321


def test_legacy_start_preserves_existing_frame():
    sock = FakeSock(_frame({"request-id": "start", "status": "started"}))
    assert impl.start_xray(sock, "xray-keys-ss", {}, "start", None) == "xray-keys-ss"
    sent = frames(sock)[0]
    assert sent["action"] == "start"
    assert sent["process-id"] == "xray-keys-ss"
    assert sent["stdin-data"] == "{}"
    assert sent["executable"] == str(happ.XRAY_BIN)


@pytest.mark.parametrize("kind", ["happ", "vless"])
def test_missing_socket_error_reaches_connect_result(tmp_path, monkeypatch, kind):
    path = tmp_path / "state"
    reason = "Happ daemon socket not found — start or update Happ"
    path.write_text(json.dumps({"pid": 123, "status": "exited", "message": reason}))
    if kind == "happ":
        monkeypatch.setattr(happ, "KEEPER_STATE", path)
        result = happ.HappProvider()._await_keeper(happ.time.time() + 1, 123)
    else:
        result = keys.KeysProvider(kind)._await_keeper(path, happ.time.time() + 1, 123)
    assert not result.success
    assert result.message == reason


def test_keys_legacy_keeper_reaches_connected(tmp_path, monkeypatch):
    sock = FakeSock(
        _frame({"request-id": "wm-keys-1", "status": "started"})
        + _frame({"event": "finished", "process-id": "xray-keys-vless", "data": "15"})
    )
    monkeypatch.setattr(keys, "KEEPER_STATE_DIR", tmp_path)
    monkeypatch.setattr(
        keys, "_load_servers", lambda: [{"uid": "id1", "name": "K", "kind": "vless"}]
    )
    monkeypatch.setattr(keys, "_build_xray_config", lambda server: {"inbounds": []})
    monkeypatch.setattr(keys, "_routing_asset_dir", lambda: None)
    monkeypatch.setattr(keys, "xray_config_error", lambda *args: None)
    monkeypatch.setattr(keys, "_open_session", lambda: sock)
    monkeypatch.setattr(keys.time, "time_ns", lambda: 1)
    keys.run_keeper("vless", "id1")
    final = json.loads((tmp_path / "keys-keeper-vless.json").read_text())
    assert final["server"] == "K"
    assert not final.get("message")
    assert frames(sock)[0]["process-id"] == "xray-keys-vless"


@pytest.mark.parametrize("kind", ["happ", "vless"])
def test_v2_rearming_keeper_stays_visible_to_switch_cancellation(tmp_path, monkeypatch, kind):
    from providers.happd import ownership

    sock = FakeSock(b"")
    sock.protocol = "v2"
    path = tmp_path / ("happ.json" if kind == "happ" else "keys-keeper-vless.json")
    pub = happ if kind == "happ" else keys
    monkeypatch.setattr(happ, "KEEPER_STATE", path)
    monkeypatch.setattr(keys, "KEEPER_STATE_DIR", tmp_path)
    monkeypatch.setattr(
        keys, "_load_servers", lambda: [{"uid": "id1", "name": "K", "kind": "vless"}]
    )
    monkeypatch.setattr(keys, "_build_xray_config", lambda server: {"inbounds": []})
    monkeypatch.setattr(impl.happmeta, "resolve_config", lambda *args, **kwargs: {"inbounds": []})
    monkeypatch.setattr(impl, "_v2_selected", lambda: True)
    monkeypatch.setattr(impl, "start_xray", lambda *args, **kwargs: "xray-core")
    monkeypatch.setattr(ownership, "bind", lambda *args: None)
    monkeypatch.setattr(pub, "_routing_asset_dir", lambda: None)
    monkeypatch.setattr(pub, "xray_config_error", lambda *args: None)
    monkeypatch.setattr(pub, "_open_session", lambda: sock)
    monkeypatch.setattr(pub, "_hold_session", lambda *args, **kwargs: ("crash", True))
    seen = []

    def switch_during_backoff(seconds):
        seen.append(json.loads(path.read_text())["status"])
        path.unlink()

    monkeypatch.setattr(pub.time, "sleep", switch_during_backoff)
    fsutil.write_json_atomic(
        path,
        {
            "protocol": "v2",
            "status": "connecting",
            "pid": os.getpid(),
            "keeper_start": ownership.process_start(os.getpid()),
        },
    )
    if kind == "happ":
        happ.run_keeper("fixture")
    else:
        keys.run_keeper("vless", "id1")
    assert seen == ["connecting"]
    assert not path.exists()


def test_v2_finished_zero_never_rearms(monkeypatch):
    sock = FakeSock(_frame({"event": "finished", "process-id": "xray-core", "data": "0"}))
    sock.protocol = "v2"
    assert happ._hold_session(sock, None, "xray-core", lambda: True)[1] is False


def test_v2_checks_state_even_during_event_stream(monkeypatch):
    sock = FakeSock(_frame({"event": "stdout", "process-id": "xray-core", "data": "noise"}))
    sock.protocol = "v2"
    reason, died = happ._hold_session(sock, None, "xray-core", lambda: False)
    assert not died
    assert "superseded" in reason
    assert not sock.sent
