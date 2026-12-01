"""Secretless real-daemon contract spike. Run only via disposable container runner."""

import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import time
from pathlib import Path

GATES = (
    "observer_list",
    "observer_refuses_start",
    "fixed_provider_start",
    "custom_id_refused",
    "normal_stop",
    "finished_zero",
    "disconnect_cleanup",
    "heartbeat_survives",
    "invalid_config_rejected",
    "geo_stage",
    "system_dns_refused",
    "staged_start",
    "foreign_stop_allowed",
)
DAEMON = Path("/opt/happ/bin/happd")
CORE = Path("/opt/happ/bin/core/xray")
CONFIG = {"inbounds": [], "outbounds": [{"protocol": "blackhole", "tag": "block"}]}


# Versions whose v2 greeting/hello contract this probe has actually exercised.
# Production open_session accepts any non-empty daemon-version; this gate does not.
KNOWN_DAEMON_VERSIONS = frozenset({"4.8.6", "4.8.11"})


def verify(evidence: dict) -> None:
    version = evidence.get("daemon_version")
    if version not in KNOWN_DAEMON_VERSIONS:
        raise ValueError("wrong daemon version")
    for field in ("daemon_sha256", "core_sha256"):
        if not isinstance(evidence.get(field), str) or not re.fullmatch(
            "[0-9a-f]{64}", evidence[field]
        ):
            raise ValueError(f"missing {field}")
    if evidence.get("client_uid") != 1000 or evidence.get("daemon_uid") != 0:
        raise ValueError("requires ordinary client against root daemon")
    for gate in GATES:
        if evidence.get("gates", {}).get(gate) is not True:
            raise ValueError(f"missing/false evidence: {gate}")


class Client:
    def __init__(self, observer=False):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(2)
        self.sock.connect("/tmp/happd-v2.sock")
        self.greeting = self.read()
        self.events = []
        self.sequence = 0
        version = self.greeting.get("daemon-version")
        if not isinstance(version, str) or not version:
            raise OSError("unsupported Happ v2 greeting")
        # Echo the advertised version — a mismatched client-hello can restart happd.
        self.request({"action": "client-hello", "version": version, "observer": observer})

    def read(self):
        def exact(size):
            data = b""
            while len(data) < size:
                chunk = self.sock.recv(size - len(data))
                if not chunk:
                    raise EOFError
                data += chunk
            return data

        size = struct.unpack(">I", exact(4))[0]
        if size > 1024 * 1024:
            raise ValueError("oversized daemon frame")
        return json.loads(exact(size))

    def request(self, frame):
        self.sequence += 1
        frame = {**frame, "request-id": f"probe-{self.sequence}"}
        data = json.dumps(frame).encode()
        self.sock.sendall(struct.pack(">I", len(data)) + data)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            self.sock.settimeout(max(0.01, deadline - time.monotonic()))
            reply = self.read()
            if "event" in reply:
                self.events.append(reply)
            elif reply.get("request-id") in (None, frame["request-id"]):
                return reply
        raise TimeoutError

    def start(self, **extra):
        return self.request(
            {"action": "start-managed", "provider": "xray-core", "config": CONFIG, **extra}
        )

    def running(self):
        return [
            p for p in self.request({"action": "list"}).get("processes", []) if p.get("running")
        ]

    def close(self):
        self.sock.close()


def probe():
    owner = Client()
    observer = Client(observer=True)
    gates = {}
    evidence = {
        "daemon_version": owner.greeting.get("daemon-version"),
        "daemon_sha256": hashlib.sha256(DAEMON.read_bytes()).hexdigest(),
        "core_sha256": hashlib.sha256(CORE.read_bytes()).hexdigest(),
        "client_uid": os.getuid(),
        "daemon_uid": 0,
        "gates": gates,
    }
    gates["observer_list"] = observer.request({"action": "list"}).get("status") == "success"
    gates["observer_refuses_start"] = observer.start().get("status") == "refused"
    gates["custom_id_refused"] = (
        owner.start(**{"process-id": "xray-ping-0"}).get("status") == "refused"
    )
    gates["fixed_provider_start"] = owner.start().get("status") == "started"
    evidence["native_ids"] = [p["process-id"] for p in observer.running()]
    # Different peer PID but same uid: record actual authority, not an assumed owner policy.
    foreign = subprocess.run(
        ["python3", str(Path(__file__).resolve()), "--foreign-stop"],
        capture_output=True,
        text=True,
        timeout=8,
        check=True,
    )
    evidence["foreign_stop_response"] = json.loads(foreign.stdout)
    gates["foreign_stop_allowed"] = evidence["foreign_stop_response"].get("status") == "stopping"
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and observer.running():
        time.sleep(0.1)
    if owner.start().get("status") != "started":
        raise ValueError("owner could not restart after foreign stop contract check")
    owner.events.clear()
    # Keep the real root-managed process idle across the daemon's 30-second budget.
    for _ in range(4):
        time.sleep(10)
        owner.request({"action": "heartbeat"})
    gates["heartbeat_survives"] = bool(observer.running())
    gates["normal_stop"] = (
        owner.request({"action": "stop", "process-id": "xray-core"}).get("status") == "stopping"
    )
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if not owner.running():
            break
        time.sleep(0.1)
    gates["finished_zero"] = any(
        e.get("event") == "finished" and str(e.get("data")) == "0" for e in owner.events
    )
    # Config boundary: a JSON object is not necessarily a valid Xray config.
    refused = owner.start(config={"outbounds": [{"protocol": "not-a-protocol"}]})
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        owner.request({"action": "list"})
        if any(
            e.get("event") == "finished" and str(e.get("data")) not in ("0", "15")
            for e in owner.events
        ):
            break
        time.sleep(0.1)
    gates["invalid_config_rejected"] = refused.get("status") in ("error", "refused") or any(
        e.get("event") == "finished" and str(e.get("data")) not in ("0", "15") for e in owner.events
    )
    transfers = [
        owner.request(
            {
                "action": "stage-xray-geo",
                "asset": asset,
                "offset": 0,
                "length": 2,
                "data": base64.b64encode(b"\x0a\x00").decode(),
            }
        )
        for asset in ("geoip", "geosite")
    ]
    evidence["geo_responses"] = transfers
    gates["geo_stage"] = all(r.get("status") == "success" for r in transfers)
    dns = owner.start(**{"system-dns": "1.1.1.1"})
    evidence["system_dns_response"] = dns
    gates["system_dns_refused"] = dns.get("status") == "refused"
    staged = owner.start(**{"staged-geo": True})
    gates["staged_start"] = staged.get("status") == "started" and bool(observer.running())
    owner.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and observer.running():
        time.sleep(0.1)
    gates["disconnect_cleanup"] = not observer.running()
    observer.close()
    print(json.dumps(evidence), flush=True)
    verify(evidence)


def main():
    if os.environ.get("OMARCHY_VPN_DISPOSABLE_HAPP_PROBE") != "1" or os.getuid() != 0:
        raise SystemExit("requires explicit disposable container runner")
    daemon = subprocess.Popen([str(DAEMON)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if Path("/tmp/happd-v2.sock").exists():
                break
            time.sleep(0.1)

        def ordinary_user():
            os.setgroups([])
            os.setgid(1000)
            os.setuid(1000)

        child = subprocess.run(
            ["python3", str(Path(__file__).resolve()), "--client"],
            preexec_fn=ordinary_user,
            timeout=75,
            check=False,
        )
        return child.returncode
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=2)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()


if __name__ == "__main__":
    import sys

    if sys.argv[1:] in (["--client"], ["--foreign-stop"]):
        if os.environ.get("OMARCHY_VPN_DISPOSABLE_HAPP_PROBE") != "1" or os.getuid() != 1000:
            raise SystemExit("requires disposable ordinary client")
        if sys.argv[1:] == ["--foreign-stop"]:
            foreign = Client()
            print(
                json.dumps(foreign.request({"action": "stop", "process-id": "xray-core"})),
                flush=True,
            )
            foreign.close()
        else:
            probe()
    else:
        raise SystemExit(main())
