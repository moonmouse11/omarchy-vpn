"""Disposable VM fixture: real providers/keepers, loopback-only synthetic credentials.

Only server config discovery and the resolver address are fixture-injected. IPC,
preflight, generated inbounds/rules/marks, native identity and disconnect are real.
"""

import hashlib
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

RUNTIME_GATES = (
    "connect",
    "attribution",
    "ping_unchanged",
    "http_tunnels",
    "dns_tunnels",
    "disconnect",
    "foreign_refused",
)
UUID = "11111111-1111-4111-8111-111111111111"
PASSWORD = "public-disposable-fixture"
SERVERS = [
    {
        "kind": "vless",
        "uid": "feedface",
        "name": "VLESS fixture",
        "host": "10.77.0.1",
        "port": 32000,
        "id": UUID,
        "encryption": "none",
        "security": "none",
        "network": "tcp",
    },
    {
        "kind": "ss",
        "uid": "cafebabe",
        "name": "SS fixture",
        "host": "10.77.0.1",
        "port": 32001,
        "method": "aes-128-gcm",
        "password": PASSWORD,
    },
]


def verify_counters(values):
    if (
        type(values.get("marked_proxy")) is not int
        or values["marked_proxy"] <= 0
        or type(values.get("direct_bad")) is not int
        or values["direct_bad"] != 0
    ):
        raise ValueError("missing marked packets or direct traffic bypass")


def verify(evidence):
    expected = {
        "daemon_version": "4.8.6",
        "core_version": "26.10.31",
        "daemon_sha256": "ef77b625ce3fe071d2a0e75636e1fc085ee6c89858700563b03f0c285fac58f1",
        "core_sha256": "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1",
    }
    for field, value in expected.items():
        if evidence.get(field) != value:
            raise ValueError(f"wrong or missing runtime identity: {field}")
    if evidence.get("cancelled") is not True or evidence.get("keepalive") is not True:
        raise ValueError("missing pending keeper cancellation or heartbeat evidence")
    if evidence.get("secret_free") is not True:
        raise ValueError("secret exposure or missing evidence")
    for kind in ("vless", "ss", "happ"):
        for gate in RUNTIME_GATES:
            if evidence.get("scenarios", {}).get(kind, {}).get(gate) is not True:
                raise ValueError(f"missing/false runtime gate: {kind}/{gate}")


def configure():
    import happmeta
    from providers import happ, keys

    original = keys._build_xray_config
    happ._routing_asset_dir = lambda: Path("/opt/happ/bin/core")
    keys._routing_asset_dir = happ._routing_asset_dir
    geo_rules = [
        {"ip": ["geoip:private"], "outboundTag": "proxy"},
        {"domain": ["geosite:google"], "outboundTag": "proxy"},
    ]

    def build(server):
        cfg = original(server)
        cfg["dns"]["servers"] = ["1.2.3.53"]
        cfg["routing"]["rules"][3:3] = geo_rules
        return cfg

    keys._build_xray_config = build
    cfg = happmeta.build_runtime_config(
        {
            "remarks": "Happ fixture",
            "outbounds": [keys._vless_outbound(SERVERS[0])],
            "dns": {"servers": ["1.2.3.53"]},
        }
    )
    cfg["routing"]["rules"][3:3] = geo_rules
    happmeta.resolve_config = lambda *args, **kwargs: cfg
    happmeta.request_subscription_update = lambda: None
    happmeta.all_servers = lambda **kwargs: []
    return happ, keys, cfg


def http_packet():
    connection = http.client.HTTPConnection("1.2.3.4", 8080, timeout=5)
    try:
        connection.request("GET", "/")
        return connection.getresponse().read(1024) == b"through-vpn-fixture"
    finally:
        connection.close()


def dns_packet():
    # The requested resolver is deliberately unreachable: TUN DNS interception must
    # send it to the generated resolver over the proxy, not the physical uplink.
    query = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07fixture\x04test\x00\x00\x01\x00\x01"
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(query, ("203.0.113.53", 53))
        answer = sock.recv(4096)
        return answer[:2] == b"\x12\x34" and answer.endswith(socket.inet_aton("203.0.113.20"))


def client():
    import delayping
    import fsutil
    from providers.common.types import VPNConnection
    from providers.happd import ownership

    happ, keys, cfg = configure()
    fsutil.write_json_atomic(keys.STORE, SERVERS)
    original_popen = subprocess.Popen
    children = []

    def spawn(args, **kwargs):
        if (
            isinstance(args, list)
            and len(args) > 2
            and args[2] in ("--happ-keeper", "--keys-keeper")
        ):
            args = [sys.executable, __file__, *args[2:]]
        process = original_popen(args, **kwargs)
        children.append(process)
        return process

    subprocess.Popen = spawn
    from providers.happd import ipc

    with ipc.open_session(observer=True) as observer:
        daemon_version = observer.daemon_version
    version = (
        subprocess.check_output([str(happ.XRAY_BIN), "version"], text=True)
        .splitlines()[0]
        .split()[1]
    )
    evidence = {
        "scenarios": {},
        "secret_free": True,
        "daemon_version": daemon_version,
        "core_version": version,
        "daemon_sha256": hashlib.sha256(Path("/opt/happ/bin/happd").read_bytes()).hexdigest(),
        "core_sha256": hashlib.sha256(happ.XRAY_BIN.read_bytes()).hexdigest(),
    }
    try:
        for kind in ("vless", "ss", "happ"):
            provider = happ.HappProvider() if kind == "happ" else keys.KeysProvider(kind)
            name = (
                "Happ fixture"
                if kind == "happ"
                else next(s["name"] for s in SERVERS if s["kind"] == kind)
            )
            result = provider.connect(
                VPNConnection(name=name, provider=provider.name, active=False)
            )
            gates = {"connect": result.success}
            evidence["scenarios"][kind] = gates
            if not result.success:
                raise RuntimeError(f"{kind} connect: {result.message}")
            before = happ._daemon_request("list")
            claim_path = happ.KEEPER_STATE if kind == "happ" else keys._kind_meta(kind)[2]
            state = ownership.read(claim_path)
            counts = {
                "happ": len(happ.HappProvider().active_connections()),
                "vless": len(keys.KeysProvider("vless").active_connections()),
                "ss": len(keys.KeysProvider("ss").active_connections()),
            }
            gates["attribution"] = counts[kind] == 1 and sum(counts.values()) == 1
            try:
                delayping.probe("xray-ping-0", cfg, "http://198.51.100.10:8080/", "uplink")
            except OSError as error:
                assert "independent Xray ping" in str(error)
            else:
                raise AssertionError("unsafe v2 Ping was permitted")
            gates["ping_unchanged"] = (
                happ._daemon_request("list")["processes"] == before["processes"]
                and ownership.read(claim_path) == state
            )
            if kind == "vless":
                time.sleep(32)  # exceed the daemon's idle budget using the real keeper heartbeat
                evidence["keepalive"] = happ._daemon_request("list")["processes"] == before[
                    "processes"
                ] and ownership.owns_native(state)
            gates["http_tunnels"] = http_packet()
            gates["dns_tunnels"] = dns_packet()
            result = provider.disconnect(
                VPNConnection(name=name, provider=provider.name, active=True)
            )
            gates["disconnect"] = (
                result.success and not ownership.generation_alive(state) and not claim_path.exists()
            )
            if not result.success:
                raise RuntimeError(f"{kind} disconnect: {result.message}")
        with ipc.open_session() as foreign:
            ipc.send_frame(
                foreign,
                {
                    "action": "start-managed",
                    "provider": "xray-core",
                    "request-id": "foreign",
                    "config": {"inbounds": [], "outbounds": [{"protocol": "blackhole"}]},
                },
            )
            deadline = time.monotonic() + 3
            while True:
                reply = ipc.read_frame(foreign, deadline)
                if reply.get("request-id") == "foreign":
                    assert reply.get("status") == "started"
                    break
            before = happ._daemon_request("list")["processes"]
            for kind in ("vless", "ss", "happ"):
                provider = happ.HappProvider() if kind == "happ" else keys.KeysProvider(kind)
                name = (
                    "Happ fixture"
                    if kind == "happ"
                    else next(s["name"] for s in SERVERS if s["kind"] == kind)
                )
                result = provider.connect(
                    VPNConnection(name=name, provider=provider.name, active=False)
                )
                evidence["scenarios"][kind]["foreign_refused"] = (
                    not result.success and happ._daemon_request("list")["processes"] == before
                )
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and happ._daemon_running_processes(fresh=True):
            time.sleep(0.05)
        happ.KEEPER_STATE.unlink(missing_ok=True)
        pending = ownership.spawn_keeper(
            happ.KEEPER_STATE,
            [sys.executable, __file__, "--happ-keeper", "Happ fixture"],
            subprocess.Popen,
        )
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            state = ownership.read(happ.KEEPER_STATE)
            if state and state.get("status") == "connecting" and ownership.keeper_alive(state):
                break
            time.sleep(0.005)
        else:
            raise AssertionError("pending keeper never advertised a verifiable owner")
        result = ownership.stop_owned(happ.KEEPER_STATE)
        pending.wait(timeout=5)
        evidence["cancelled"] = (
            result.success
            and not happ.KEEPER_STATE.exists()
            and not happ._daemon_running_processes(fresh=True)
        )
        encoded = json.dumps(evidence)
        evidence["secret_free"] = UUID not in encoded and PASSWORD not in encoded
        verify(evidence)
    except BaseException:
        subprocess.run(["ip", "route", "show", "table", "all"], check=False)
        subprocess.run(["ss", "-nt"], check=False)
        raise
    finally:
        for child in children:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=5)
        print(json.dumps(evidence), flush=True)


def origin():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"through-vpn-fixture"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    # HTTPServer reverse-resolves its own bind IP before listen; no DNS exists here.
    socket.getfqdn = lambda *args: "fixture.test"
    server = http.server.HTTPServer(("1.2.3.4", 8080), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.bind(("1.2.3.53", 53))
        while True:
            query, peer = dns.recvfrom(4096)
            reply = (
                query[:2]
                + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                + query[12:]
                + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04"
                + socket.inet_aton("203.0.113.20")
            )
            dns.sendto(reply, peer)


def proxy():
    config = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "10.77.0.1",
                "port": 32000,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            },
            {
                "listen": "10.77.0.1",
                "port": 32001,
                "protocol": "shadowsocks",
                "settings": {"method": "aes-128-gcm", "password": PASSWORD, "network": "tcp,udp"},
            },
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    raw = json.dumps(config).encode()
    fd = os.memfd_create("synthetic-proxy", 0)
    os.write(fd, raw)
    os.lseek(fd, 0, 0)
    os.dup2(fd, 0)
    os.close(fd)
    os.execv("/opt/happ/bin/core/xray", ["xray", "run", "-config", "stdin:"])


if __name__ == "__main__":
    if os.environ.get("OMARCHY_VPN_DISPOSABLE_HAPP_PROBE") != "1":
        raise SystemExit("requires disposable VM fixture runner")
    if sys.argv[1:] == ["--origin"]:
        origin()
    elif sys.argv[1:] == ["--proxy"]:
        proxy()
    elif sys.argv[1:] and sys.argv[1] in ("--happ-keeper", "--keys-keeper"):
        happ, keys, _ = configure()
        if sys.argv[1] == "--happ-keeper":
            happ.run_keeper("Happ fixture")
        else:
            keys.run_keeper(sys.argv[2], sys.argv[3])
    elif sys.argv[1:] == ["--client"] and os.getuid() == 1000:
        client()
    else:
        raise SystemExit("invalid disposable fixture mode")
