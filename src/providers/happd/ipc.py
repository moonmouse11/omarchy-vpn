"""Trusted legacy/v2 happd endpoints and bounded framed JSON sessions."""

import json
import os
import socket
import stat
import struct
import time
from pathlib import Path
from typing import Literal

MAX_FRAME_BYTES = 16 * 1024 * 1024
Protocol = Literal["legacy", "v2"]
LEGACY_SOCKET = Path("/tmp/happd.sock")  # noqa: S108  # NOSONAR — fixed upstream endpoint, validated
V2_SOCKET = Path("/tmp/happd-v2.sock")  # noqa: S108  # NOSONAR — fixed upstream endpoint, validated


class JSONFrameError(OSError):
    """Malformed payload, distinct from a broken transport."""


class Session(socket.socket):
    protocol: Protocol = "legacy"
    daemon_version: str | None = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._frame_buffer = bytearray()


def select_endpoint(legacy: Path, v2: Path) -> tuple[Path, Protocol]:
    endpoints: tuple[tuple[Path, Protocol], ...] = ((v2, "v2"), (legacy, "legacy"))
    for path, protocol in endpoints:
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0, os.getuid()):
            raise OSError(f"refusing untrusted happd socket at {path}")
        return path, protocol
    raise OSError("Happ daemon socket not found — start or update Happ")


def read_frame(sock: socket.socket, deadline: float) -> dict:
    previous = sock.gettimeout()
    # A keeper idle timeout is not a frame boundary: retain partially received bytes.
    data = getattr(sock, "_frame_buffer", bytearray())

    def exact(size: int) -> None:
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("happd frame deadline exceeded")
            sock.settimeout(remaining)
            chunk = sock.recv(min(size - len(data), 65536))
            if not chunk:
                raise ConnectionError("happd closed the connection")
            data.extend(chunk)

    try:
        exact(4)
        size = struct.unpack(">I", data[:4])[0]
        if not 0 < size <= MAX_FRAME_BYTES:
            raise OSError("happd frame is empty or too large")
        exact(4 + size)
        payload = data[4 : 4 + size]
        del data[: 4 + size]
        try:
            frame = json.loads(payload)
        except (UnicodeError, ValueError) as error:
            raise JSONFrameError("invalid happd JSON frame") from error
        if not isinstance(frame, dict):
            raise OSError("happd frame must be a JSON object")
        return frame
    finally:
        sock.settimeout(previous)


def send_frame(sock: socket.socket, frame: dict) -> None:
    payload = json.dumps(frame).encode()
    if len(payload) > MAX_FRAME_BYTES:
        raise OSError("happd frame is too large")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def open_session(
    legacy: Path = LEGACY_SOCKET,
    v2: Path = V2_SOCKET,
    *,
    observer: bool = False,
    timeout: float = 1.5,
) -> Session:
    path, protocol = select_endpoint(legacy, v2)
    sock = Session(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.protocol = protocol
    sock.settimeout(timeout)
    deadline = time.monotonic() + timeout
    try:
        sock.connect(str(path))
        # Authenticate the connected peer too: the pathname may change after lstat.
        _, peer_uid, _ = struct.unpack(
            "3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if peer_uid not in (0, os.getuid()):
            raise OSError(f"refusing untrusted happd peer at {path}")
        if protocol == "v2":
            greeting = read_frame(sock, deadline)
            version = greeting.get("daemon-version")
            # Accept any non-empty advertised version; echo it below. Sending a
            # different client version can restart happd — never invent one.
            if greeting.get("event") != "connected" or not isinstance(version, str) or not version:
                raise OSError("unsupported Happ v2 greeting")
            sock.daemon_version = version
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            request_id = "client-hello"
            send_frame(
                sock,
                {
                    "action": "client-hello",
                    "version": version,
                    "observer": observer,
                    "request-id": request_id,
                },
            )
            # Push events can precede the reply; never treat them as an acknowledgement.
            while True:
                reply = read_frame(sock, deadline)
                if reply.get("request-id") == request_id:
                    break
            if reply.get("status") != "success":
                raise OSError("Happ v2 handshake refused")
        sock.settimeout(timeout)
        return sock
    except BaseException:
        sock.close()
        raise
