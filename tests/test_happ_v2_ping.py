"""A v2 ping must never replace or stop the sole live xray-core slot."""

import socket

import pytest

import delayping
import happmeta
import vpn_manager
from app import ping
from providers import happ


def v2_endpoint(tmp_path, monkeypatch):
    path = tmp_path / "v2"
    monkeypatch.setattr(happ, "HAPPD_V2_SOCK", path)
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path))
    return sock


@pytest.mark.parametrize("scope", [{}, {"server": ["Happ", "DE", "1"]}])
def test_skip_reason_is_reported_for_all_and_scoped_ping(tmp_path, monkeypatch, scope):
    monkeypatch.setattr(delayping, "QUEUE", tmp_path / "queue")
    monkeypatch.setattr(delayping, "PROGRESS", tmp_path / "progress")
    monkeypatch.setattr(ping, "_ping_lock", lambda: tmp_path / "lock")
    monkeypatch.setattr(ping, "refresh_bar", lambda: None)
    reason = "Happ IPC v2 does not support independent Xray ping processes"
    monkeypatch.setattr(
        vpn_manager,
        "_measure",
        lambda *args: ({"DE": {"ms": None, "skipped": True, "reason": reason}}, True),
    )
    assert reason in vpn_manager.ping_now(scope)[1]


def test_v2_probe_never_opens_or_mutates_session(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("v2 Ping must not open, start or stop a managed session")

    with v2_endpoint(tmp_path, monkeypatch):
        for name in ("_open_session", "_send_frame", "_daemon_request"):
            monkeypatch.setattr(happ, name, forbidden)
        with pytest.raises(OSError, match="independent Xray ping"):
            delayping.probe("xray-ping-0", {}, "https://example.invalid", None)


def test_v2_probe_closes_session_if_precheck_missed(monkeypatch):
    """Defense in depth: if the socket check races, still refuse after open."""
    closed = []

    class Session:
        protocol = "v2"

        def close(self):
            closed.append(True)

    monkeypatch.setattr(delayping, "_happ_ping_unavailable", lambda: None)
    monkeypatch.setattr(delayping, "_free_port", lambda: 41234)
    monkeypatch.setattr(happ, "_open_session", Session)
    with pytest.raises(OSError, match=r"^Happ IPC v2 does not support independent Xray ping"):
        delayping.probe("xray-ping-0", {}, "https://example.invalid", None)
    assert closed == [True]


def test_v2_sweep_skips_happ_but_still_measures_incy(tmp_path, monkeypatch):
    monkeypatch.setattr(happmeta, "PING_CACHE", tmp_path / "pings")
    monkeypatch.setattr(delayping, "PROGRESS", tmp_path / "progress")
    monkeypatch.setattr(happmeta, "uplink_interface", lambda: None)
    monkeypatch.setattr(delayping, "incy_probe", lambda *args: 42.0)

    def forbidden(*args):
        pytest.fail("must classify v2 Happ before launching probes")

    monkeypatch.setattr(delayping, "probe", forbidden)
    with v2_endpoint(tmp_path, monkeypatch):
        results = delayping.run([("Happ", {}), ("Key", {})], [], True, xray_incy=[("INCY", {})])
    for name in ("Happ", "Key"):
        assert results[name]["skipped"] is True
        assert "independent Xray ping" in results[name]["reason"]
    assert results["INCY"]["ms"] == 42.0
    assert not delayping.PROGRESS.exists()
