"""The facade keeps its patch surface while using negotiated sessions."""

import json
import struct

import pytest

from providers import happ
from providers.happd import ipc


class ReplySocket:
    def __init__(self):
        body = json.dumps({"status": "success", "processes": []}).encode()
        self.incoming = struct.pack(">I", len(body)) + body
        self.sent = b""
        self.closed = False

    def recv(self, count):
        data, self.incoming = self.incoming[:count], self.incoming[count:]
        return data

    def sendall(self, data):
        self.sent += data

    def settimeout(self, value):
        pass

    def gettimeout(self):
        return 1.5

    def close(self):
        self.closed = True


def test_daemon_status_uses_observer_session(monkeypatch):
    sock = ReplySocket()
    calls = []

    def open_session(*args, **kwargs):
        calls.append(kwargs)
        return sock

    monkeypatch.setattr(ipc, "open_session", open_session)
    assert happ._daemon_request("list") == {"status": "success", "processes": []}
    assert calls[0]["observer"] is True
    assert sock.closed


def test_v2_short_request_requires_exact_correlation(monkeypatch):
    sock = ReplySocket()
    sock.protocol = "v2"
    monkeypatch.setattr("providers.happd.happ.time.time_ns", lambda: 123)

    def frame(value):
        body = json.dumps(value).encode()
        return struct.pack(">I", len(body)) + body

    sock.incoming = b"".join(
        [
            frame({"status": "success", "unmatched": True}),
            frame({"status": "success", "request-id": "other", "unmatched": True}),
            frame({"status": "success", "request-id": "wm-request-123", "matched": True}),
        ]
    )
    monkeypatch.setattr(ipc, "open_session", lambda *args, **kwargs: sock)
    assert happ._daemon_request("list").get("matched") is True
    assert sock.closed


def test_facade_rejects_oversized_frame_before_body():
    sock = ReplySocket()
    sock.incoming = struct.pack(">I", ipc.MAX_FRAME_BYTES + 1)
    with pytest.raises(OSError, match="large"):
        happ._recv_frame(sock)


def test_keeper_open_session_uses_owner_role(monkeypatch):
    sock = ReplySocket()
    calls = []

    def open_session(*args, **kwargs):
        calls.append(kwargs)
        return sock

    monkeypatch.setattr(ipc, "open_session", open_session)
    assert happ._open_session() is sock
    assert calls[0]["observer"] is False
