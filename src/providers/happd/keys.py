"""Manual key providers — Shadowsocks (ss://) and VLESS (vless://) servers.

Imported keys run as TUN-mode xray-core processes through the same
privileged happd daemon Happ uses, so these servers get menu entries with
✓/✗ ping and killswitch "all" integration for free. Replaces the old
Outline AppImage launcher (the Outline GUI rejects vless keys and legacy
shadowsocks ciphers outright). One provider instance per protocol, both
backed by the same store; each kind gets its own happd process id, tun
interface and keeper state.

ss:// SIP002 `ss://base64(method:password)@host:port[/?query]#name` (plus
the legacy base64-JSON form); keys with plugin=/prefix= are rejected —
xray has no outline-sdk prefix obfuscation.

vless:// `vless://uuid@host:port?security=…&type=…#name` with the standard
share-link query params (reality/tls, grpc/ws/tcp).
"""

import base64
import binascii
import contextlib
import fcntl
import json
import os
import re
import secrets
import sys
import urllib.parse
from collections.abc import Iterator
from pathlib import Path

import fsutil
import happmeta
import logutil
from providers.common.types import ActionResult, PingTarget, VPNConnection, VPNProvider

from . import happ as _happ_impl
from . import ownership

IFACES = {"ss": "keys-ss-tun0", "vless": "keys-vless-tun0"}  # ≤15 chars (kernel IFNAMSIZ)
LABELS = {"ss": "Shadowsocks", "vless": "VLESS"}
STORE = Path.home() / ".config/vpn-manager/keys.json"
KEEPER_STATE_DIR = Path.home() / ".local/state/vpn-manager"
XRAY_TIMEOUT = 20  # seconds to wait for happd's start ack
XRAY_BIN = _happ_impl.XRAY_BIN


def _pub():
    import providers.keys as m  # noqa: PLC0415 — tests patch providers.keys

    return m


def _kind_meta(kind: str) -> tuple[str, str, Path]:
    """(happd process-id, tun interface, keeper state path) for a kind."""
    if kind not in IFACES:  # explicit gate — kind reaches here from CLI args
        raise ValueError(f"unknown key kind: {kind!r}")
    return (
        f"xray-keys-{kind}",
        IFACES[kind],
        _pub().KEEPER_STATE_DIR / f"keys-keeper-{kind}.json",
    )


# xray 26 shadowsocks methods — AEAD only; the legacy stream ciphers
# (aes-*-cfb/ctr, chacha20, salsa20, rc4-md5) were REMOVED from the core,
# so key-shop cfb keys are unusable on any modern core
_SS_SCHEME = "ss://"
_VLESS_SCHEME = "vless://"
_GARBLED_HOSTPORT = "garbled host:port in key"
_ERR_NOT_SS = f"not an {_SS_SCHEME} key"
_ERR_NOT_VLESS = f"not a {_VLESS_SCHEME} key"
_ERR_NO_KEY_IN_FILE = f"No {_SS_SCHEME} or {_VLESS_SCHEME} key found in the file"
_ERR_UNSUPPORTED_SCHEME = f"unsupported key scheme (supported: {_SS_SCHEME}, {_VLESS_SCHEME})"

METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

_KEY_RE = re.compile(r"(?:ss|vless)://[^\s'\"]+")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


# ── key parsing ───────────────────────────────────────────────────────────────


def _loose_b64(text: str) -> bytes:
    """base64 decode tolerating missing padding and either alphabet."""
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except binascii.Error, ValueError:
        return base64.b64decode(padded)


def _parse_host_port(text: str) -> tuple[str, int]:
    if text.startswith("["):
        end = text.find("]")
        if end == -1 or end + 1 >= len(text) or text[end + 1] != ":":
            raise ValueError(_GARBLED_HOSTPORT)
        host, port_s = text[1:end], text[end + 2 :]
    elif ":" in text:
        host, _, port_s = text.rpartition(":")
    else:
        raise ValueError(_GARBLED_HOSTPORT)
    if not host or not port_s.isdigit():
        raise ValueError(_GARBLED_HOSTPORT)
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ValueError("port out of range in key")
    return host, port


def _split_fragment_query(rest: str) -> tuple[str, str, str | None]:
    """rest -> (rest, query, name) splitting off #fragment and ?query.
    Key-shop names carry a site attribution suffix ("Canada #41259 /
    keyshop.example") — drop it, it makes menu rows unreadable."""
    name = None
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        name = urllib.parse.unquote(frag).strip() or None
        if name and " / " in name:
            name = name.split(" / ", 1)[0].strip() or None
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    return rest, query, name


def _legacy_json(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"cannot decode legacy key JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("legacy key is not a JSON object")
    return data


def parse_ss_key(url: str) -> dict:
    """ss:// key -> {"kind": "ss", "name", "host", "port", "method", "password"}.

    Raises ValueError with a user-facing reason for anything unsupported."""
    rest = url.strip()
    if not rest.lower().startswith(_SS_SCHEME):
        raise ValueError(_ERR_NOT_SS)
    rest, query, name = _split_fragment_query(rest[5:])

    if query:
        params = urllib.parse.parse_qs(query)
        if params.get("plugin"):
            raise ValueError("plugin= keys are not supported (xray has no such plugin)")
        if params.get("prefix"):
            raise ValueError("outline-sdk prefix obfuscation is not supported by xray")

    userinfo_b64 = None
    hostpart = ""
    if "@" in rest:
        userinfo_b64, hostpart = rest.rsplit("@", 1)

    host = ""
    port = 0
    method = password = ""
    if userinfo_b64 is not None:
        try:
            decoded = _loose_b64(userinfo_b64).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"cannot decode key credentials: {e}") from e
        if decoded.lstrip().startswith("{"):
            # legacy with explicit host: ss://base64(json)@host:port
            legacy = _legacy_json(decoded)
            method = str(legacy.get("method") or "")
            password = str(legacy.get("password") or "")
            if legacy.get("server"):
                host = str(legacy["server"])
                port = int(legacy.get("server_port") or 0)
            if not host and hostpart:
                host, port = _parse_host_port(hostpart)
        else:
            # SIP002: ss://base64(method:password)@host:port
            if ":" not in decoded:
                raise ValueError("key credentials lack method:password")
            method, password = decoded.split(":", 1)
            host, port = _parse_host_port(hostpart)
    else:
        # legacy: ss://base64(json) — host/port live inside the JSON
        try:
            raw = _loose_b64(rest).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError) as e:
            raise ValueError(f"cannot decode legacy key JSON: {e}") from e
        legacy = _legacy_json(raw)
        method = str(legacy.get("method") or "")
        password = str(legacy.get("password") or "")
        host = str(legacy.get("server") or "")
        port = int(legacy.get("server_port") or 0)

    if not host or not port or not 1 <= port <= 65535:
        raise ValueError("key has no usable server")

    method = method.lower().strip()
    if method not in METHODS:
        supported = ", ".join(sorted(METHODS))
        raise ValueError(f"unsupported method {method!r} (xray supports: {supported})")
    if not password:
        raise ValueError("empty password in key")

    return {
        "kind": "ss",
        "name": name or f"{host}:{port}",
        "host": host,
        "port": port,
        "method": method,
        "password": password,
    }


def parse_vless_key(url: str) -> dict:
    """vless:// share link -> server dict (kind "vless", outbound params)."""
    rest = url.strip()
    if not rest.lower().startswith(_VLESS_SCHEME):
        raise ValueError(_ERR_NOT_VLESS)
    rest, query, name = _split_fragment_query(rest[8:])
    rest = rest.split("/", 1)[0]  # tolerate trailing junk after host:port
    if "@" not in rest:
        raise ValueError("garbled vless key (no @)")
    uuid, hostpart = rest.rsplit("@", 1)
    uuid = uuid.strip()
    if not _UUID_RE.match(uuid):
        raise ValueError("vless key has an invalid UUID")
    host, port = _parse_host_port(hostpart)

    params = urllib.parse.parse_qs(query)

    def p(key: str) -> str | None:
        return params.get(key, [None])[0]

    encryption = (p("encryption") or "none").lower()
    if encryption not in ("none", "zero"):
        raise ValueError(f"unsupported vless encryption {encryption!r} (xray: none)")
    security = (p("security") or "none").lower()
    if security not in ("none", "tls", "xtls", "reality"):
        raise ValueError(f"unsupported vless security {security!r}")
    if security == "reality" and not p("pbk"):
        raise ValueError("vless reality requires pbk (public key)")
    network = (p("type") or "tcp").lower()
    if network not in ("tcp", "grpc", "ws"):
        raise ValueError(f"unsupported vless transport {network!r} (supported: tcp, grpc, ws)")

    return {
        "kind": "vless",
        "name": name or f"{host}:{port}",
        "host": host,
        "port": port,
        "id": uuid,
        "flow": p("flow"),
        "security": security,
        "sni": p("sni") or p("peer"),
        "fp": p("fp"),
        "pbk": p("pbk"),
        "sid": p("sid"),
        "spx": p("spx"),
        "network": network,
        "serviceName": p("serviceName"),
        "mode": p("mode"),
        "authority": p("authority"),
        "path": p("path"),
        "ws_host": p("host"),
        "headerType": p("headerType"),
    }


def parse_key(url: str) -> dict:
    """Any supported key scheme -> server dict."""
    lowered = url.strip().lower()
    if lowered.startswith(_SS_SCHEME):
        return parse_ss_key(url)
    if lowered.startswith(_VLESS_SCHEME):
        return parse_vless_key(url)
    raise ValueError(_ERR_UNSUPPORTED_SCHEME)


# ── server store (keys carry passwords/UUIDs — keep it 0600) ──────────────────


def _load_servers() -> list[dict]:
    try:
        data = json.loads(_pub().STORE.read_text())
    except OSError, json.JSONDecodeError:
        return []
    return [s for s in data if isinstance(s, dict) and s.get("host")]


@contextlib.contextmanager
def _store_lock() -> Iterator[None]:
    path = _pub().STORE
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _save_servers(servers: list[dict]) -> None:
    fsutil.write_json_atomic(_pub().STORE, servers, ensure_ascii=False, indent=1)


def _key_fields(server: dict) -> tuple:
    """What makes two imported keys the same key."""
    secret = server.get("password") or server.get("id") or ""
    return (server["kind"], server.get("method", ""), secret, server["host"], server["port"])


def _new_uid() -> str:
    # Random, never derived from the key: the uid is a keeper argv argument,
    # visible to every local user in `ps`. A hash of the secret (the old
    # sha1 id) handed out 32 bits of it — enough to brute-force a weak
    # Shadowsocks password offline (CodeQL: weak hashing of sensitive data).
    return secrets.token_hex(4)


def _ensure_uids() -> list[dict]:
    """Give keys imported before uids existed one, saving once. Called on the
    connect path only — the 3-second --status tick never writes the store."""
    with _store_lock():
        servers = _load_servers()
        missing = [s for s in servers if not s.get("uid")]
        if missing:
            for server in missing:
                server["uid"] = _new_uid()
            _save_servers(servers)
        return servers


def add_server(parsed: dict) -> ActionResult:
    """Store a parsed key; identical keys dedupe, same-name keys get a suffix."""
    with _store_lock():
        servers = _load_servers()
        if any(_key_fields(s) == _key_fields(parsed) for s in servers):
            return ActionResult(False, f"Already imported: {parsed['name']}")
        parsed["uid"] = _new_uid()
        name = parsed["name"]
        if any(s["name"] == name for s in servers):
            n = 2
            while any(s["name"] == f"{name} ({n})" for s in servers):
                n += 1
            parsed["name"] = f"{name} ({n})"
        servers.append(parsed)
        _save_servers(servers)
        return ActionResult(True, f"Imported: {parsed['name']}")


def _find_server(name: str) -> dict | None:
    servers = _load_servers()
    exact = [s for s in servers if s["name"] == name]
    if exact:
        return exact[0]
    sub = [s for s in servers if name.lower() in s["name"].lower()]
    return sub[0] if len(sub) == 1 else None


# ── xray config ───────────────────────────────────────────────────────────────


def _ss_outbound(server: dict) -> dict:
    return {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [
                {
                    "address": server["host"],
                    "port": server["port"],
                    "method": server["method"],
                    "password": server["password"],
                }
            ]
        },
        "tag": "proxy",
    }


def _vless_outbound(server: dict) -> dict:
    user = {"id": server["id"], "encryption": "none"}
    if server.get("flow"):
        user["flow"] = server["flow"]
    stream: dict = {
        "network": server.get("network") or "tcp",
        "security": server.get("security") or "none",
    }
    security = stream["security"]
    if security == "reality":
        reality = {
            "serverName": server.get("sni") or server["host"],
            "fingerprint": server.get("fp") or "chrome",
        }
        if server.get("pbk"):
            reality["publicKey"] = server["pbk"]
        if server.get("sid"):
            reality["shortId"] = server["sid"]
        if server.get("spx"):
            reality["spiderX"] = server["spx"]
        stream["realitySettings"] = reality
    elif security in ("tls", "xtls"):
        tls: dict = {"serverName": server.get("sni") or server["host"]}
        if server.get("fp"):
            tls["fingerprint"] = server["fp"]
        stream["tlsSettings"] = tls
    network = stream["network"]
    if network == "grpc":
        grpc: dict = {"serviceName": server.get("serviceName") or ""}
        if server.get("mode") == "multi":
            grpc["multiMode"] = True
        if server.get("authority"):
            grpc["authority"] = server["authority"]
        stream["grpcSettings"] = grpc
    elif network == "ws":
        ws: dict = {"path": server.get("path") or "/"}
        if server.get("ws_host"):
            ws["headers"] = {"Host": server["ws_host"]}
        stream["wsSettings"] = ws
    elif network == "tcp" and server.get("headerType"):
        stream["tcpSettings"] = {"header": {"type": server["headerType"]}}
    return {
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": server["host"], "port": server["port"], "users": [user]}]
        },
        "streamSettings": stream,
        "tag": "proxy",
    }


def _build_xray_config(server: dict) -> dict:
    """Full TUN-mode xray config with the key's outbound, composed the same
    way Happ server configs are (shared inbounds/dns/routing)."""
    outbound = _ss_outbound(server) if server["kind"] == "ss" else _vless_outbound(server)
    cfg = happmeta.build_runtime_config({"remarks": server["name"], "outbounds": [outbound]})
    # distinct tun from Happ's "happ-xray" (172.19.0.1/30) so both can be
    # told apart and, where routing allows, coexist
    for inbound in cfg.get("inbounds", []):
        if inbound.get("protocol") == "tun":
            inbound["settings"]["name"] = IFACES[server["kind"]]
            inbound["settings"]["gateway"] = ["172.19.4.1/30"]
    return cfg


# ── Keeper: long-lived happd session owning the xray process ─────────────────


def _iface_exists(name: str) -> bool:
    return Path(f"/sys/class/net/{name}").exists()


def _write_keeper_state(state_path: Path, state: dict, own: bool = False) -> None:
    if own and state.get("protocol") == "v2":
        ownership.write_owned(state_path, state)
        return
    if own:
        current = _read_keeper_state(state_path)
        if current is not None and current.get("pid", state["pid"]) != state["pid"]:
            return  # a newer keeper owns the file
    with contextlib.suppress(OSError):
        fsutil.write_json_atomic(state_path, state)


def _read_keeper_state(state_path: Path) -> dict | None:
    pub = _pub()
    remote = pub._read_keeper_state
    if remote is not _read_keeper_state:
        return remote(state_path)
    try:
        data = json.loads(state_path.read_text())
    except OSError, json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def run_keeper(kind: str, server_id: str) -> None:
    """Send the start frame for one key server and hold the session open
    (happd reaps managed processes when the starting client disconnects).
    Mirrors providers.happ.run_keeper."""
    pub = _pub()
    process_id, iface, state_path = pub._kind_meta(kind)
    logutil.log(f"keys keeper: starting ({kind} {server_id})")
    state: dict = {"status": "connecting", "pid": os.getpid(), "server": server_id}
    if _happ_impl._v2_selected() or os.environ.get(ownership.CLAIM_ENV) == "1":
        state.update(
            protocol="v2",
            keeper_start=ownership.process_start(os.getpid()),
            kind=kind,
            interface=iface,
        )
        if not ownership.claim(state_path, state):
            return  # cancelled/replaced even before our first claim
    else:
        _write_keeper_state(state_path, state)  # retain legacy first-claim behavior
    attempts = 0
    exit_reason = "unknown"
    try:
        server = next((s for s in pub._load_servers() if s.get("uid") == server_id), None)
        if server is None:
            state.update(status="error", message="server not found in store")
            _write_keeper_state(state_path, state, own=state.get("protocol") == "v2")
            return
        cfg = pub._build_xray_config(server)
        if reason := pub.xray_config_error(cfg, pub._routing_asset_dir()):
            logutil.log(f"keys keeper: xray rejected the config: {reason}")
            state.update(status="error", message=f"xray rejected the config: {reason}")
            _write_keeper_state(state_path, state, own=True)
            return

        # happd occasionally kills the managed xray without telling us (observed
        # after ~1-9 min, no journal trace). Re-arm the start a few times on an
        # unexpected tunnel death — but never on "happd sent stopped": that is
        # the user's own disconnect and must not be fought.
        max_attempts = 3
        backoff = 3.0
        while True:
            attempts += 1
            sock = pub._open_session()
            try:
                request_id = f"wm-keys-{pub.time.time_ns()}"
                if getattr(sock, "protocol", "legacy") == "v2":
                    state["protocol"] = "v2"
                native_id = _happ_impl.start_xray(
                    sock,
                    process_id,
                    cfg,
                    request_id,
                    pub._routing_asset_dir(),
                    hooks=pub,
                    owns_state=lambda: (
                        (_read_keeper_state(state_path) or {}).get("pid") == os.getpid()
                    ),
                )
                if state.get("protocol") == "v2":
                    ownership.bind(
                        sock,
                        state,
                        iface,
                        lambda: (_read_keeper_state(state_path) or {}).get("pid") == os.getpid(),
                    )
                state.update(status="connected", server=server["name"], kind=kind, uid=server_id)
                _write_keeper_state(state_path, state, own=True)
                logutil.log(
                    f"keys keeper: connected ({server['name']})"
                    + (f", re-arm {attempts}/{max_attempts}" if attempts > 1 else "")
                )

                sock.settimeout(15)
                exit_reason, died = pub._hold_session(
                    sock,
                    iface,
                    native_id,
                    owns_state=lambda: (
                        (_read_keeper_state(state_path) or {}).get("pid") == os.getpid()
                    ),
                    iface_exists=pub._iface_exists,
                )
            finally:
                sock.close()
            logutil.log(f"keys keeper: tunnel ended: {exit_reason}")
            if not died:
                break
            if attempts >= max_attempts:
                pub.notify_failure(
                    f"{LABELS[kind]} — tunnel lost",
                    f"{server['name']}: xray kept dying, gave up after {attempts} attempts "
                    "— see vpn-manager.log / journalctl -u happd",
                )
                break
            if state.get("protocol") == "v2":
                state["status"] = "connecting"  # switch teardown must see a sleeping re-arm
                _write_keeper_state(state_path, state, own=True)
            logutil.log(f"keys keeper: xray died unexpectedly, re-arming in {backoff:.0f}s")
            pub.time.sleep(backoff)
            backoff = min(backoff * 3, 30)
            current = _read_keeper_state(state_path)
            if current is None or current.get("pid") != os.getpid():
                # a disconnect/new keeper removed or replaced the state file
                # while we slept — this keeper no longer owns the session
                logutil.log("keys keeper: ownership lost, aborting re-arm")
                break
    except (OSError, ConnectionError) as e:
        logutil.log(f"keys keeper: session error: {e}")
        if state.get("status") == "connecting":
            state.update(status="error", message=str(e))
            _write_keeper_state(state_path, state, own=True)
    except Exception as e:  # noqa: BLE001 - always record keeper failures
        logutil.log(f"keys keeper: unexpected error: {e}")
        state.update(status="error", message=str(e))
        _write_keeper_state(state_path, state, own=True)
    finally:
        state.update(status="exited")
        _write_keeper_state(state_path, state, own=True)
        logutil.log("keys keeper: exited")


# ── Provider ──────────────────────────────────────────────────────────────────


class KeysProvider(VPNProvider):
    """One protocol's view of the shared key store (kind: "ss" | "vless")."""

    ping_supported = True

    def __init__(self, kind: str):
        self._kind = kind

    @property
    def name(self) -> str:
        return LABELS[self._kind]

    @property
    def tunnel_iface(self) -> str:
        return IFACES[self._kind]

    def active_connections(self) -> list[VPNConnection]:
        pub = _pub()
        process_id, iface, state_path = pub._kind_meta(self._kind)
        tun = Path(f"/sys/class/net/{iface}")
        state = _read_keeper_state(state_path)
        up = (
            state.get("kind") == self._kind and ownership.owns_native(state, interface=iface)
            if state and state.get("protocol") == "v2"
            else process_id in pub._daemon_running_processes() or tun.exists()
        )
        if not up:
            return []
        if not state or state.get("status") not in ("connected", "connecting"):
            return []
        server = state.get("server")
        if not server:
            return []
        return [
            VPNConnection(
                name=server,
                provider=self.name,
                active=True,
                interface=iface,
            )
        ]

    def connections(self) -> list[VPNConnection]:
        pub = _pub()
        process_id, iface, state_path = pub._kind_meta(self._kind)
        servers = [s for s in pub._load_servers() if s.get("kind") == self._kind]
        if not servers:
            return []
        active_name = None
        state = _read_keeper_state(state_path)
        up = (
            state.get("kind") == self._kind and ownership.owns_native(state, interface=iface)
            if state and state.get("protocol") == "v2"
            else process_id in pub._daemon_running_processes()
            or Path(f"/sys/class/net/{iface}").exists()
        )
        if up and state and state.get("status") in ("connected", "connecting"):
            active_name = state.get("server")
        return [
            VPNConnection(
                name=s["name"],
                provider=self.name,
                active=s["name"] == active_name,
                interface=iface if s["name"] == active_name else None,
            )
            for s in servers
        ]

    def ping_targets(self) -> list[PingTarget]:
        pub = _pub()
        return [
            (s["name"], s["host"], s["port"])
            for s in pub._load_servers()
            if s.get("kind") == self._kind
        ]

    def connect(self, connection: VPNConnection) -> ActionResult:
        _ensure_uids()
        pub = _pub()
        server = pub._find_server(connection.name)
        if server is None or server.get("kind") != self._kind:
            return ActionResult(False, f"Unknown {self.name} server: {connection.name}")
        try:
            self._stop_running()  # one server per protocol at a time
            return self._headless_connect(server["uid"])
        except OSError as error:
            return ActionResult(False, str(error))

    def _headless_connect(self, server_id: str) -> ActionResult:
        pub = _pub()
        _, iface, state_path = pub._kind_meta(self._kind)
        manager = Path(__file__).resolve().parent.parent.parent / "vpn_manager.py"
        cmd = [sys.executable, str(manager), "--keys-keeper", self._kind, server_id]
        if _happ_impl._v2_selected():
            keeper = ownership.spawn_keeper(
                state_path, cmd, pub.subprocess.Popen, kind=self._kind, interface=iface
            )
        else:
            state_path.unlink(missing_ok=True)
            keeper = pub.subprocess.Popen(
                cmd,
                stdout=pub.subprocess.DEVNULL,
                stderr=pub.subprocess.DEVNULL,
                start_new_session=True,
            )
        try:
            # happd can be slow to ack
            return self._await_keeper(state_path, pub.time.time() + 25, keeper.pid)
        finally:
            pub._invalidate_procs_cache()

    def _await_keeper(self, state_path: Path, deadline: float, pid: int) -> ActionResult:
        pub = _pub()
        while pub.time.time() < deadline:
            state = _read_keeper_state(state_path)
            if state and state.get("pid") == pid:  # not a replaced keeper's (see happ)
                if state.get("status") == "connected":
                    return ActionResult(True, f"Connected: {state.get('server', self.name)}")
                if state.get("status") == "error":
                    return ActionResult(False, state.get("message", "keeper error"))
                if state.get("status") == "exited":
                    return ActionResult(
                        False, state.get("message", "keeper exited before connecting — see log")
                    )
            pub.time.sleep(0.2)
        return ActionResult(False, "keeper timeout — see log")

    def _stop_running(self) -> None:
        pub = _pub()
        process_id, iface, state_path = pub._kind_meta(self._kind)
        state = _read_keeper_state(state_path)
        if _happ_impl._v2_selected() or (state or {}).get("protocol") == "v2":
            if (
                state
                and state.get("kind") == self._kind
                and ownership.owns_native(state, interface=iface)
            ):
                result = ownership.stop_owned(state_path, interface=iface)
                if not result.success:
                    raise OSError(result.message)
                pub._invalidate_procs_cache()
            return
        if process_id not in pub._daemon_running_processes(fresh=True):
            return
        pub._daemon_request("stop", **{"process-id": process_id})
        pub._invalidate_procs_cache()
        deadline = pub.time.time() + 5
        while pub.time.time() < deadline:
            if not Path(f"/sys/class/net/{iface}").exists():
                return
            pub.time.sleep(0.3)

    def disconnect(self, connection: VPNConnection) -> ActionResult:
        # Unlinking the keeper state file (all branches) aborts a keeper
        # that is sleeping between re-arm attempts — do it FIRST so even a
        # failed stop cannot leave a sleeping keeper behind to resurrect.
        pub = _pub()
        process_id, _, state_path = pub._kind_meta(self._kind)
        if (
            _happ_impl._v2_selected()
            or (_read_keeper_state(state_path) or {}).get("protocol") == "v2"
        ):
            result = ownership.stop_owned(state_path, interface=self.tunnel_iface)
            pub._invalidate_procs_cache()
            return result
        state_path.unlink(missing_ok=True)
        if process_id not in pub._daemon_running_processes(fresh=True):
            return ActionResult(success=False, message=f"{self.name} is not connected")
        resp = pub._daemon_request("stop", **{"process-id": process_id})
        pub._invalidate_procs_cache()
        if not resp or resp.get("status") not in ("stopping", "success"):
            error = resp.get("error", "no response") if resp else "happd unreachable"
            return ActionResult(success=False, message=f"Failed to stop: {error}")
        return ActionResult(success=True, message=f"Disconnected: {self.name}")

    def import_config(self, path: str) -> ActionResult:
        # the menu input may be a pasted key itself, not a file path
        text = path.strip()
        if text.lower().startswith((_SS_SCHEME, _VLESS_SCHEME)):
            try:
                return add_server(parse_key(text))
            except ValueError as e:
                return ActionResult(False, f"Bad key: {e}")
        try:
            text = Path(path).read_text(errors="replace")
        except OSError as e:
            return ActionResult(False, f"Cannot read {path}: {e}")
        match = _KEY_RE.search(text)
        if not match:
            return ActionResult(False, _ERR_NO_KEY_IN_FILE)
        try:
            parsed = parse_key(match.group(0))
        except ValueError as e:
            return ActionResult(False, f"Bad key: {e}")
        return add_server(parsed)

    def delete_config(self, connection: VPNConnection) -> ActionResult:
        if connection.active:
            return ActionResult(False, f"Disconnect {connection.name} first")
        with _store_lock():
            servers = _load_servers()
            kept = [
                s
                for s in servers
                if not (s.get("kind") == self._kind and s["name"] == connection.name)
            ]
            if len(kept) == len(servers):
                return ActionResult(False, f"Unknown {self.name} server: {connection.name}")
            _save_servers(kept)
            return ActionResult(True, f"Deleted: {connection.name}")
