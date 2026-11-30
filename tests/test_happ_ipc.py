"""Trusted endpoint selection and bounded, versioned happd framing."""

import json
import os
import socket
import struct
import threading
import time

import pytest

from providers import happ
from providers.happd import ipc


def wire(data):
    body = json.dumps(data).encode()
    return struct.pack(">I", len(body)) + body


def test_legacy_only_and_v2_preference(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    with socket.socket(socket.AF_UNIX) as a, socket.socket(socket.AF_UNIX) as b:
        a.bind(str(old))
        assert ipc.select_endpoint(old, new) == (old, "legacy")
        b.bind(str(new))
        assert ipc.select_endpoint(old, new) == (new, "v2")


def test_invalid_v2_never_downgrades(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(old))
        new.write_text("not a socket")
        with pytest.raises(OSError, match="untrusted"):
            ipc.select_endpoint(old, new)
        new.unlink()
        new.symlink_to(old)
        with pytest.raises(OSError, match="untrusted"):
            ipc.select_endpoint(old, new)


@pytest.mark.parametrize("failure", [PermissionError, ConnectionRefusedError])
def test_v2_connect_failure_closes_without_legacy_attempt(tmp_path, monkeypatch, failure):
    old, new = tmp_path / "old", tmp_path / "new"
    attempts, sessions = [], []
    original = ipc.Session

    class FailingSession(original):
        def connect(self, path):
            attempts.append(path)
            raise failure("fixture rejection")

    def factory(*args):
        session = FailingSession(*args)
        sessions.append(session)
        return session

    with socket.socket(socket.AF_UNIX) as a, socket.socket(socket.AF_UNIX) as b:
        a.bind(str(old))
        b.bind(str(new))
        monkeypatch.setattr(ipc, "Session", factory)
        with pytest.raises(failure):
            ipc.open_session(old, new)
    assert attempts == [str(new)]
    assert sessions[0].fileno() == -1


def test_connected_peer_owner_checked_before_sending_secrets(tmp_path, monkeypatch):
    old, new = tmp_path / "old", tmp_path / "new"
    monkeypatch.setattr(
        ipc.Session, "getsockopt", lambda *args: struct.pack("3i", 123, os.getuid() + 1234, 1234)
    )
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(new))
        server.listen()
        with pytest.raises(OSError, match=r"untrusted.*peer"):
            ipc.open_session(old, new)
        with server.accept()[0] as accepted:
            assert accepted.recv(1) == b""


def test_missing_socket_has_actionable_error(tmp_path):
    with pytest.raises(OSError, match="not found"):
        ipc.select_endpoint(tmp_path / "old", tmp_path / "new")


@pytest.mark.parametrize("value", [[], "string", None, 3])
def test_only_object_frames_accepted(value):
    a, b = socket.socketpair()
    with a, b:
        b.sendall(wire(value))
        with pytest.raises(OSError, match="object"):
            ipc.read_frame(a, time.monotonic() + 1)


@pytest.mark.parametrize("raw", [b"\xff", b"{bad"])
def test_invalid_json_utf8_rejected(raw):
    a, b = socket.socketpair()
    with a, b:
        b.sendall(struct.pack(">I", len(raw)) + raw)
        with pytest.raises(OSError, match="JSON"):
            ipc.read_frame(a, time.monotonic() + 1)


def test_declared_size_rejected_without_reading_body():
    a, b = socket.socketpair()
    with a, b:
        b.sendall(struct.pack(">I", ipc.MAX_FRAME_BYTES + 1))
        with pytest.raises(OSError, match="large"):
            ipc.read_frame(a, time.monotonic() + 1)


def test_partial_eof():
    a, b = socket.socketpair()
    with a, b:
        b.sendall(b"\x00\x00")
        b.shutdown(socket.SHUT_WR)
        with pytest.raises(OSError, match="closed"):
            ipc.read_frame(a, time.monotonic() + 1)


def test_read_has_total_deadline():
    a, b = socket.socketpair()
    with a, b:
        b.sendall(b"\x00")
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            ipc.read_frame(a, start + 0.04)
        assert time.monotonic() - start < 0.5


@pytest.mark.parametrize("cut", [1, 3, 4, 9, -1])
def test_session_resumes_partial_frame_after_idle_timeout(cut):
    frame = wire({"event": "stdout", "process-id": "xray-core", "data": "fragmented"})
    first, peer = socket.socketpair()
    with ipc.Session(fileno=first.detach()) as session, peer:
        session.settimeout(0.2)
        peer.sendall(frame[:cut])
        with pytest.raises(TimeoutError):
            ipc.read_frame(session, time.monotonic() + 0.02)
        assert session.gettimeout() == 0.2
        peer.sendall(frame[cut:] + wire({"status": "success"}))
        assert ipc.read_frame(session, time.monotonic() + 0.2) == {
            "event": "stdout",
            "process-id": "xray-core",
            "data": "fragmented",
        }
        assert ipc.read_frame(session, time.monotonic() + 0.2) == {"status": "success"}


def test_keeper_survives_frame_fragmented_across_its_idle_tick():
    first, peer = socket.socketpair()
    frame = wire({"event": "stdout", "process-id": "xray-core", "data": "fragmented"})
    ready = threading.Event()
    errors = []
    with ipc.Session(fileno=first.detach()) as session, peer:
        session.protocol = "v2"

        def writer():
            try:
                peer.sendall(frame[:3])
                ready.set()
                time.sleep(1.5)  # cross the keeper's real one-second idle timeout
                peer.sendall(
                    frame[3:] + wire({"event": "finished", "process-id": "xray-core", "data": "0"})
                )
            except OSError as error:
                errors.append(error)

        worker = threading.Thread(target=writer, daemon=True)
        worker.start()
        try:
            assert ready.wait(2)
            deadline = time.monotonic() + 5
            reason, died = happ._hold_session(
                session, None, "xray-core", lambda: time.monotonic() < deadline
            )
            assert "stopped on request" in reason and died is False
        finally:
            worker.join(timeout=2)
        assert not worker.is_alive() and not errors


def test_partial_frames_are_not_shared_between_sessions():
    first, peer = socket.socketpair()
    second, other = socket.socketpair()
    with (
        ipc.Session(fileno=first.detach()) as a,
        peer,
        ipc.Session(fileno=second.detach()) as b,
        other,
    ):
        frame = wire({"event": "stdout", "data": "first"})
        peer.sendall(frame[:9])
        with pytest.raises(TimeoutError):
            ipc.read_frame(a, time.monotonic() + 0.02)
        other.sendall(wire({"status": "success"}))
        assert ipc.read_frame(b, time.monotonic() + 0.2) == {"status": "success"}
        peer.sendall(frame[9:])
        assert ipc.read_frame(a, time.monotonic() + 0.2) == {"event": "stdout", "data": "first"}


@pytest.mark.parametrize("observer", [True, False])
@pytest.mark.parametrize("push_token", [False, True])
def test_real_unix_handshake(tmp_path, observer, push_token):
    old, new = tmp_path / "old", tmp_path / "new"
    got = []
    errors = []
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(new))
        server.listen()
        server.settimeout(2)

        def peer():
            try:
                with server.accept()[0] as client:
                    client.sendall(
                        wire(
                            {"event": "connected", "daemon-version": "4.8.6", "privilege-level": 2}
                        )
                    )
                    got.append(ipc.read_frame(client, time.monotonic() + 1))
                    if push_token:
                        client.sendall(wire({"event": "push-token", "token": "synthetic-token"}))
                    client.sendall(
                        wire({"status": "success", "request-id": got[-1].get("request-id")})
                    )
            except (OSError, ValueError) as error:
                errors.append(error)

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        with ipc.open_session(old, new, observer=observer) as session:
            assert session.protocol == "v2"
            assert session.daemon_version == "4.8.6"
            assert "token" not in vars(session)
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert not errors
    assert got[0]["action"] == "client-hello"
    assert got[0]["version"] == "4.8.6"
    assert got[0]["observer"] is observer
    assert isinstance(got[0].get("request-id"), str)
    assert "executable" not in got[0]


@pytest.mark.parametrize(
    "greeting",
    [
        {"event": "connected"},  # missing daemon-version
        {"event": "connected", "daemon-version": ""},
        {"event": "connected", "daemon-version": 4},
        {"event": "ready", "daemon-version": "4.8.11"},
        {"daemon-version": "4.8.11"},
    ],
)
def test_v2_malformed_greeting_closes_without_legacy_fallback(tmp_path, greeting):
    old, new = tmp_path / "old", tmp_path / "new"
    errors = []
    with socket.socket(socket.AF_UNIX) as legacy, socket.socket(socket.AF_UNIX) as server:
        legacy.bind(str(old))
        legacy.listen()
        legacy.settimeout(0.05)
        server.bind(str(new))
        server.listen()
        server.settimeout(1)

        def peer():
            try:
                with server.accept()[0] as client:
                    client.settimeout(1)
                    client.sendall(wire(greeting))
                    # Malformed greeting must be refused before client-hello.
                    if client.recv(1) != b"":
                        errors.append(AssertionError("expected closed socket"))
            except OSError as error:
                errors.append(error)

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        with pytest.raises(OSError, match=r"unsupported"):
            ipc.open_session(old, new, timeout=0.3)
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert not errors
        with pytest.raises(TimeoutError):
            legacy.accept()


@pytest.mark.parametrize("version", ["4.8.11", "9.0.0"])
def test_v2_echoes_any_nonempty_daemon_version(tmp_path, version):
    old, new = tmp_path / "old", tmp_path / "new"
    got = []
    errors = []
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(new))
        server.listen()
        server.settimeout(2)

        def peer():
            try:
                with server.accept()[0] as client:
                    client.sendall(wire({"event": "connected", "daemon-version": version}))
                    got.append(ipc.read_frame(client, time.monotonic() + 1))
                    client.sendall(
                        wire({"status": "success", "request-id": got[-1].get("request-id")})
                    )
            except (OSError, ValueError) as error:
                errors.append(error)

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        with ipc.open_session(old, new) as session:
            assert session.protocol == "v2"
            assert session.daemon_version == version
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert not errors
    assert got[0]["action"] == "client-hello"
    assert got[0]["version"] == version


def test_v2_refused_hello_closes_without_legacy_fallback(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    errors = []
    with socket.socket(socket.AF_UNIX) as legacy, socket.socket(socket.AF_UNIX) as server:
        legacy.bind(str(old))
        legacy.listen()
        legacy.settimeout(0.05)
        server.bind(str(new))
        server.listen()
        server.settimeout(1)

        def peer():
            try:
                with server.accept()[0] as client:
                    client.settimeout(1)
                    client.sendall(wire({"event": "connected", "daemon-version": "4.8.11"}))
                    hello = ipc.read_frame(client, time.monotonic() + 1)
                    client.sendall(
                        wire({"status": "refused", "request-id": hello.get("request-id")})
                    )
            except OSError as error:
                errors.append(error)

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        with pytest.raises(OSError, match=r"refused"):
            ipc.open_session(old, new, timeout=0.3)
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert not errors
        with pytest.raises(TimeoutError):
            legacy.accept()


@pytest.mark.parametrize("reply_kind", ["refused", "uncorrelated", "events_only"])
def test_handshake_requires_correlated_reply_with_original_deadline(tmp_path, reply_kind):
    old, new = tmp_path / "old", tmp_path / "new"
    errors = []
    stop = threading.Event()
    with socket.socket(socket.AF_UNIX) as legacy, socket.socket(socket.AF_UNIX) as server:
        legacy.bind(str(old))
        legacy.listen()
        legacy.settimeout(0.03)
        server.bind(str(new))
        server.listen()
        server.settimeout(1)

        def peer():
            try:
                with server.accept()[0] as client:
                    client.settimeout(1)
                    client.sendall(wire({"event": "connected", "daemon-version": "4.8.6"}))
                    hello = ipc.read_frame(client, time.monotonic() + 1)
                    if reply_kind == "refused":
                        client.sendall(wire({"status": "success", "request-id": "unrelated"}))
                        client.sendall(wire({"event": "push-token", "token": "synthetic-token"}))
                        client.sendall(
                            wire({"status": "refused", "request-id": hello.get("request-id")})
                        )
                    elif reply_kind == "uncorrelated":
                        client.sendall(wire({"status": "success"}))
                    else:
                        deadline = time.monotonic() + 0.5
                        while time.monotonic() < deadline and not stop.is_set():
                            client.sendall(
                                wire({"event": "push-token", "token": "synthetic-token"})
                            )
                            stop.wait(0.005)
                    if client.recv(1) != b"":
                        errors.append(AssertionError("expected closed socket"))
            except BrokenPipeError, ConnectionResetError:
                pass
            except OSError as error:
                errors.append(error)

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        start = time.monotonic()
        try:
            expected = OSError if reply_kind == "refused" else TimeoutError
            with pytest.raises(expected), ipc.open_session(old, new, timeout=0.08):
                pass
        finally:
            stop.set()
            worker.join(timeout=2)
        assert time.monotonic() - start < 0.75
        assert not worker.is_alive()
        assert not errors
        with pytest.raises(TimeoutError):
            legacy.accept()


def test_unrelated_socket_owner_rejected(tmp_path, monkeypatch):
    old, new = tmp_path / "old", tmp_path / "new"
    real_lstat = type(new).lstat
    foreign_uid = max(os.getuid(), 1000) + 1

    def unrelated(path):
        result = real_lstat(path)
        values = list(result)
        values[4] = foreign_uid
        return os.stat_result(values)

    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(new))
        monkeypatch.setattr(type(new), "lstat", unrelated)
        with pytest.raises(OSError, match="untrusted"):
            ipc.select_endpoint(old, new)
