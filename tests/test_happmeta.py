import email.message
import hashlib
import json
import os
import socket
import subprocess
import time

import pytest

import happmeta


def _fake_providers(monkeypatch, tmp_path, providers):
    """providers() stubbed away from the real Happ log."""
    monkeypatch.setattr(happmeta, "PROVIDERS_CACHE", tmp_path / "prov-cache.json")
    monkeypatch.setattr(happmeta, "_parse_providers", lambda: providers)
    mtime = tmp_path / "log-marker"
    mtime.write_text("x")
    monkeypatch.setattr(happmeta, "LOG_FILE", mtime)


def test_parse_providers_reads_real_log(tmp_path, monkeypatch):
    """The real regexes run against a fixture log (no stubbing of the parser):
    url format, name-by-host fallback, routing.json name fallback."""
    log = tmp_path / "subscription_log.txt"
    log.write_text(
        "[05.08.2026 12:53:51] [UPDATE][INFO] "
        "Subscription #4242 starting update from: https://sub.example.net/abc\n"
        "[05.08.2026 12:53:52] [UPDATE][INFO] "
        "🌺 Provider B VPN fetching subscription from sub.example.net\n"
        "[05.08.2026 12:53:53] [UPDATE][INFO] "
        "Subscription #7 starting update from: https://sub.com/123\n"
        "[05.08.2026 12:53:54] [UPDATE][INFO] "
        "MyProv fetching subscription from sub.com\n"
    )
    routing = tmp_path / "routing.json"
    routing.write_text(json.dumps({"routings": [{"subscriptionId": 42, "name": "LegacyRouting"}]}))
    monkeypatch.setattr(happmeta, "LOG_FILE", log)
    monkeypatch.setattr(happmeta, "ROUTING_FILE", routing)

    providers = happmeta._parse_providers()
    # name found via host fallback: the named url is the bare host of the url
    assert providers["4242"] == {
        "name": "🌺 Provider B VPN",
        "url": "https://sub.example.net/abc",
    }
    # same host fallback, name attached later in the log
    assert providers["7"] == {"name": "MyProv", "url": "https://sub.com/123"}
    # known id without a log url: name only, from routing.json
    assert providers["42"] == {"name": "LegacyRouting", "url": None}


def _added_providers(tmp_path, monkeypatch, log_text):
    log = tmp_path / "subscription_log.txt"
    log.write_text(log_text)
    routing = tmp_path / "routing.json"
    routing.write_text(json.dumps({"routings": []}))
    monkeypatch.setattr(happmeta, "LOG_FILE", log)
    monkeypatch.setattr(happmeta, "ROUTING_FILE", routing)
    return happmeta._parse_providers()


def test_parse_providers_added_subscription(tmp_path, monkeypatch):
    """Newly added subscriptions log `Subscription being added: <url>` with no
    id line — they must appear with a stable synthesized id and resolved name."""
    log_text = (
        "[20.09.2026 02:15:22] Subscription being added: "
        "https://shop.example.org/cart/TOKEN\n"
        "[20.09.2026 02:15:22] [UPDATE][INFO] "
        "Provider C fetching subscription from shop.example.org\n"
    )
    providers = _added_providers(tmp_path, monkeypatch, log_text)
    (sub_id,) = [i for i, p in providers.items() if "shop.example.org" in p["url"]]
    assert sub_id == "h" + hashlib.sha1(b"https://shop.example.org/cart/TOKEN").hexdigest()[:10]
    assert providers[sub_id] == {
        "name": "Provider C",
        "url": "https://shop.example.org/cart/TOKEN",
    }
    # deterministic across runs/parses (on-disk cache stays valid)
    assert _added_providers(tmp_path, monkeypatch, log_text) == providers


def test_parse_providers_added_url_dedupes_real_id(tmp_path, monkeypatch):
    """A url with both a real id line and a `being added` line yields one
    provider keyed by the real id."""
    providers = _added_providers(
        tmp_path,
        monkeypatch,
        "[20.09.2026 02:15:12] Subscription #42 starting update from: https://sub.com/123\n"
        "[20.09.2026 02:15:12] Subscription being added: https://sub.com/123\n",
    )
    assert providers == {"42": {"name": "Subscription 42", "url": "https://sub.com/123"}}


def test_parse_providers_readded_url_updates_real_id(tmp_path, monkeypatch):
    """A provider re-added with a fresh token for a host that already has a
    real id keeps the stable id and adopts the newest url — no duplicate
    provider group."""
    providers = _added_providers(
        tmp_path,
        monkeypatch,
        "[18.09.2026 01:48:27] Subscription #7 starting update from: https://a.com/t1\n"
        "[20.09.2026 02:15:22] Subscription being added: https://a.com/t2\n",
    )
    assert providers == {"7": {"name": "Subscription 7", "url": "https://a.com/t2"}}


def test_parse_providers_readded_picks_path_matching_id(tmp_path, monkeypatch):
    """Two real ids on one host + a re-added url: the id whose current url
    shares the longest path prefix adopts it — a sibling subscription on the
    same host must not swallow another's rotated token."""
    providers = _added_providers(
        tmp_path,
        monkeypatch,
        "[18.09.2026 01:00:00] Subscription #1 starting update from: https://host.com/a\n"
        "[18.09.2026 01:00:01] Subscription #2 starting update from: https://host.com/b\n"
        "[20.09.2026 02:15:22] Subscription being added: https://host.com/b2\n",
    )
    assert providers == {
        "1": {"name": "Subscription 1", "url": "https://host.com/a"},
        "2": {"name": "Subscription 2", "url": "https://host.com/b2"},
    }


def test_parse_providers_stale_added_line_ignored(tmp_path, monkeypatch):
    """An added line OLDER than the host's newest real update line is stale:
    the real url must survive and no synthesized provider appears for it."""
    providers = _added_providers(
        tmp_path,
        monkeypatch,
        "[18.09.2026 01:48:27] Subscription #7 starting update from: https://a.com/t1\n"
        "[19.09.2026 02:00:00] Subscription being added: https://a.com/t2\n"
        "[20.09.2026 02:15:12] Subscription #7 starting update from: https://a.com/t3\n",
    )
    assert providers == {"7": {"name": "Subscription 7", "url": "https://a.com/t3"}}


def test_parse_providers_added_without_name_uses_host(tmp_path, monkeypatch):
    """Added url with no matching `fetching subscription from` line: the host
    is the display name."""
    providers = _added_providers(
        tmp_path,
        monkeypatch,
        "[20.09.2026 02:18:49] Subscription being added: https://sub.provider-e.example/new/TOK\n",
    )
    (sub_id,) = providers.keys()
    assert sub_id == "h" + hashlib.sha1(b"https://sub.provider-e.example/new/TOK").hexdigest()[:10]
    assert providers[sub_id] == {
        "name": "sub.provider-e.example",
        "url": "https://sub.provider-e.example/new/TOK",
    }


def test_server_params_trojan_fallback(tmp_path, monkeypatch):
    """Trojan (non-vless) servers must still get host/port for ping+labels."""
    trojan = {
        "remarks": "tr",
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "protocol": "trojan",
                "settings": {"servers": [{"address": "tr.example.com", "port": 443}]},
                "streamSettings": {"network": "ws", "security": "tls"},
            },
        ],
    }
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [trojan])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")

    params = happmeta.server_params("tr")
    assert params["host"] == "tr.example.com"
    assert params["port"] == 443
    assert params["protocol"] == "trojan"
    assert params["network"] == "ws"
    # the protocol part renders next to the ✓ availability mark
    ping_file = tmp_path / "ping.json"
    monkeypatch.setattr(happmeta, "PING_CACHE", ping_file)
    ping_file.write_text(json.dumps({"tr": {"ms": 42.0, "at": time.time()}}))
    assert happmeta.protocol_label(trojan) == "trojan/ws/tls"
    assert happmeta.server_info_suffix("tr", "trojan/ws/tls") == "✓ 42 ms · trojan/ws/tls"


def test_protocol_label_variants():
    assert happmeta.protocol_label(_HYSTERIA_BALANCER) == "hysteria/tls"  # no hysteria/hysteria
    vless = {
        "outbounds": [
            {
                "protocol": "vless",
                "streamSettings": {"network": "tcp", "security": "reality"},
            }
        ]
    }
    assert happmeta.protocol_label(vless) == "vless/tcp/reality"  # the common case is shown too
    assert happmeta.protocol_label({"outbounds": [{"protocol": "freedom"}]}) == ""


def test_server_info_suffix_shows_protocol_without_ping(tmp_path, monkeypatch):
    monkeypatch.setattr(happmeta, "PING_CACHE", tmp_path / "none.json")
    assert happmeta.server_info_suffix("never-pinged", "hysteria/tls") == "hysteria/tls"


def test_build_runtime_config_merges_like_gui():
    server_cfg = {
        "remarks": "test",
        "dns": {"servers": ["1.1.1.1"], "queryStrategy": "UseIPv4"},
        "inbounds": [{"port": 10808, "protocol": "socks"}],
        "outbounds": [
            {"protocol": "vless", "tag": "proxy"},
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
                {"network": "tcp,udp", "outboundTag": "proxy"},  # sub catch-all, must drop
            ]
        },
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    assert [i["protocol"] for i in cfg["inbounds"]] == ["socks", "http", "tun"]
    proxy_inbounds = {
        inbound["protocol"]: inbound
        for inbound in cfg["inbounds"]
        if inbound["protocol"] in {"socks", "http"}
    }
    assert {name: inbound.get("listen") for name, inbound in proxy_inbounds.items()} == {
        "socks": "127.0.0.1",
        "http": "127.0.0.1",
    }
    assert "listen" not in next(
        inbound for inbound in cfg["inbounds"] if inbound["protocol"] == "tun"
    )
    assert cfg["dns"]["tag"] == "dns-in"
    tags = [o["tag"] for o in cfg["outbounds"]]
    assert "dns-out" in tags and "dns-direct" in tags and len(tags) == 4
    rules = cfg["routing"]["rules"]
    assert rules[0]["process"] == ["self/", "xray"]
    assert rules[-1] == {"network": "tcp,udp", "outboundTag": "proxy"}
    catch_alls = [r for r in rules if r.get("outboundTag") == "proxy" and r.get("network")]
    assert len(catch_alls) == 1
    assert any(r.get("protocol") == ["bittorrent"] for r in rules)


def test_build_runtime_config_tunnels_dns_out_through_proxy():
    """dns-in -> direct is needed to bootstrap the proxy outbound's own
    resolution, but that meant app-level DNS queries (tun-in -> dns-out ->
    dns-in -> direct) leaked out the real network. dns-out must chain its
    transport through "proxy" instead."""
    server_cfg = {
        "remarks": "test",
        "outbounds": [{"protocol": "vless", "tag": "proxy"}],
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    dns_out = next(o for o in cfg["outbounds"] if o["tag"] == "dns-out")
    assert dns_out["streamSettings"]["sockopt"]["dialerProxy"] == "proxy"
    assert "proxySettings" not in dns_out  # removed in xray 26.x: refuses to start

    # a subscription that already ships its own dns outbound must also be
    # chained, not left leaking
    server_cfg2 = {
        "remarks": "test2",
        "outbounds": [
            {"protocol": "vless", "tag": "proxy"},
            {"protocol": "dns", "tag": "dns-out"},
        ],
    }
    cfg2 = happmeta.build_runtime_config(server_cfg2)
    dns_out2 = next(o for o in cfg2["outbounds"] if o["tag"] == "dns-out")
    assert dns_out2["streamSettings"]["sockopt"]["dialerProxy"] == "proxy"
    assert "proxySettings" not in dns_out2  # removed in xray 26.x: refuses to start


def test_all_servers_groups_by_provider(tmp_path, monkeypatch):
    sub_server = {
        "remarks": "🇦🇹 Austria",
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {"vnext": [{"address": "at.example.com", "port": 8443}]},
                "streamSettings": {"network": "tcp", "security": "reality"},
            }
        ],
    }
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "ProvA", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [sub_server])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    servers = happmeta.all_servers()
    assert len(servers) == 1
    assert servers[0]["provider_name"] == "ProvA"
    assert servers[0]["name"] == "🇦🇹 Austria"


def test_resolve_config_prefers_subscription(tmp_path, monkeypatch):
    sub_server = {"remarks": "S", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [sub_server])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    cfg = happmeta.resolve_config("S")
    assert cfg["inbounds"][2]["protocol"] == "tun"  # merged
    assert cfg["remarks"] == "S"


def test_resolve_config_exact_beats_prefix(tmp_path, monkeypatch):
    # P0 regression: "Germany" must not win over "Germany 4" by substring.
    germany = {"remarks": "Germany", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    germany4 = {"remarks": "Germany 4", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [germany, germany4])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    assert happmeta.resolve_config("Germany 4")["remarks"] == "Germany 4"
    assert happmeta.resolve_config("Germany")["remarks"] == "Germany"


def test_resolve_config_ambiguous_prefix_returns_none(tmp_path, monkeypatch):
    # An emoji-less name matching two servers is ambiguous: refuse to guess.
    g1 = {"remarks": "🇩🇪 Germany 1", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    g11 = {"remarks": "🇩🇪 Germany 11", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [g1, g11])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    assert happmeta.resolve_config("Germany 1") is None


def test_resolve_config_captured_fallback(tmp_path, monkeypatch):
    captured = {"🇪🇪 Estonia": {"remarks": "ee", "inbounds": []}}
    configs = tmp_path / "xray-configs.json"
    configs.write_text(json.dumps(captured))
    _fake_providers(monkeypatch, tmp_path, {})
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", configs)
    assert happmeta.resolve_config("Estonia") == captured["🇪🇪 Estonia"]


def test_all_servers_status_path_never_fetches(tmp_path, monkeypatch):
    sub_server = {"remarks": "S", "outbounds": [{"protocol": "vless"}]}
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})

    def boom(sub_id, url):
        raise AssertionError("status path touched the network")

    monkeypatch.setattr(happmeta, "fetch_subscription", boom)
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)

    # no cache yet: empty list, no network
    assert happmeta.all_servers(allow_fetch=False) == []
    # stale cache: served as-is, still no network
    (tmp_path / "subscription-1.json").write_text(
        json.dumps({"at": time.time() - 99999, "servers": [sub_server]})
    )
    servers = happmeta.all_servers(allow_fetch=False)
    assert [s["name"] for s in servers] == ["S"]


def _vless_outbound(host, port):
    return {
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port}]},
        "streamSettings": {"network": "tcp", "security": "reality"},
    }


def test_all_servers_hides_captured_dupe_at_same_address(tmp_path, monkeypatch):
    """A subscription can rename/re-decorate a server's remarks while the
    underlying server stays put — the stale capture under the OLD name must
    not appear as a spurious 'no provider' duplicate of the very same
    server, now correctly listed under its subscription. Matched by
    (host, port), not name, since renames change the name by definition."""
    sub_server = {
        "remarks": "🇩🇪 Germany 4 - Gemini",
        "outbounds": [_vless_outbound("1.2.3.4", 8443)],
    }
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "ProvA", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [sub_server])

    captured = {
        # same address as the subscription entry, old undecorated name -> hide
        "Germany 4 - Gemini": {"outbounds": [_vless_outbound("1.2.3.4", 8443)]},
        # different address entirely -> a genuinely separate server, keep
        "Some Other Live Server": {"outbounds": [_vless_outbound("5.6.7.8", 8443)]},
    }
    configs = tmp_path / "xray-configs.json"
    configs.write_text(json.dumps(captured, ensure_ascii=False))
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", configs)

    servers = happmeta.all_servers()
    names = {s["name"] for s in servers}
    assert names == {"🇩🇪 Germany 4 - Gemini", "Some Other Live Server"}
    misc = [s for s in servers if s["provider_name"] == "Other / no provider"]
    assert [s["name"] for s in misc] == ["Some Other Live Server"]


def test_all_servers_keeps_captured_entry_with_unparseable_address(tmp_path, monkeypatch):
    """A capture whose own outbound can't be parsed must fall back to the
    name-only check rather than being silently (and wrongly) hidden."""
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "ProvA", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [])
    configs = tmp_path / "xray-configs.json"
    configs.write_text(json.dumps({"Weird": {"outbounds": []}}))
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", configs)

    servers = happmeta.all_servers()
    assert [s["name"] for s in servers] == ["Weird"]


def test_request_subscription_update_spawns_when_stale(tmp_path, monkeypatch):
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    spawned = []
    monkeypatch.setattr(happmeta.subprocess, "Popen", lambda cmd, **kw: spawned.append(cmd))
    happmeta.request_subscription_update()  # no cache at all -> stale
    assert spawned and "--update-subs" in spawned[0]


def test_request_subscription_update_single_flight(tmp_path, monkeypatch):
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    # a refresh attempt started a moment ago (worker running or just failed)
    (tmp_path / "subs-refresh.json").write_text(json.dumps({"at": time.time()}))
    spawned = []
    monkeypatch.setattr(happmeta.subprocess, "Popen", lambda cmd, **kw: spawned.append(cmd))
    happmeta.request_subscription_update()  # stale cache, but no second spawn
    assert not spawned


def test_request_subscription_update_spawns_after_retry_window(tmp_path, monkeypatch):
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    (tmp_path / "subs-refresh.json").write_text(
        json.dumps({"at": time.time() - happmeta.SUBS_REFRESH_RETRY - 1})
    )
    spawned = []
    monkeypatch.setattr(happmeta.subprocess, "Popen", lambda cmd, **kw: spawned.append(cmd))
    happmeta.request_subscription_update()
    assert spawned and "--update-subs" in spawned[0]


def test_request_subscription_update_blocks_while_worker_pid_alive(tmp_path, monkeypatch):
    """Retry window alone is not enough: a slow worker outliving SUBS_REFRESH_RETRY
    must still suppress a second --update-subs spawn while its PID is alive."""
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    (tmp_path / "subs-refresh.json").write_text(
        json.dumps(
            {
                "at": time.time() - happmeta.SUBS_REFRESH_RETRY - 1,
                "pid": os.getpid(),
                "failed": {},
            }
        )
    )
    spawned = []
    monkeypatch.setattr(happmeta.subprocess, "Popen", lambda cmd, **kw: spawned.append(cmd))
    happmeta.request_subscription_update()
    assert not spawned


def test_refresh_pid_alive_handles_lookup_and_permission(monkeypatch):
    from happ import subscriptions as happ_subscriptions

    def missing(pid, sig):
        raise ProcessLookupError

    def denied(pid, sig):
        raise PermissionError

    monkeypatch.setattr(happ_subscriptions.os, "kill", missing)
    assert happ_subscriptions._refresh_pid_alive(1) is False
    monkeypatch.setattr(happ_subscriptions.os, "kill", denied)
    assert happ_subscriptions._refresh_pid_alive(1) is True
    assert happ_subscriptions._refresh_pid_alive(0) is False
    assert happ_subscriptions._refresh_pid_alive("1") is False


def test_update_subscriptions_stamps_marker_even_on_failure(tmp_path, monkeypatch):
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)

    def boom(sub_id, url, force=False):
        raise OSError("network down")

    monkeypatch.setattr(happmeta, "_fetch_subscription", boom)
    assert happmeta.update_subscriptions() == {"P": "network down"}  # must not raise
    state = json.loads((tmp_path / "subs-refresh.json").read_text())
    assert time.time() - state["at"] < 5
    assert happmeta._subs_refresh_in_progress()


def test_fetch_subscription_cache_is_private(tmp_path, monkeypatch):

    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    headers_file = tmp_path / "headers.json"
    headers_file.write_text(json.dumps({"User-Agent": "Happ/1.0"}))
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)

    class FakeResp:
        def read(self, size=-1):
            return json.dumps([{"remarks": "S", "outbounds": [{}]}]).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(happmeta, "_open_https", lambda req, timeout: FakeResp())
    servers = happmeta.fetch_subscription("1", "https://x/1")
    assert [s["remarks"] for s in servers] == ["S"]
    assert ((tmp_path / "subscription-1.json").stat().st_mode & 0o777) == 0o600


def _fresh_sub_cache(tmp_path, monkeypatch):
    """A younger-than-SUB_MAX_AGE cache + captured headers, urlopen recorded."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    (tmp_path / "subscription-1.json").write_text(
        json.dumps(
            {
                "at": time.time(),
                "url": "https://x/1",
                "servers": [{"remarks": "Cached", "outbounds": [{}]}],
            }
        )
    )
    headers_file = tmp_path / "headers.json"
    headers_file.write_text(json.dumps({"User-Agent": "Happ/1.0"}))
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)

    calls = []

    class FakeResp:
        def read(self, size=-1):
            return json.dumps([{"remarks": "Fetched", "outbounds": [{}]}]).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        happmeta,
        "_open_https",
        lambda req, timeout: calls.append(req) or FakeResp(),
    )
    return calls


def test_fetch_subscription_fresh_cache_skips_network_by_default(tmp_path, monkeypatch):
    calls = _fresh_sub_cache(tmp_path, monkeypatch)
    servers = happmeta.fetch_subscription("1", "https://x/1")
    assert [s["remarks"] for s in servers] == ["Cached"]
    assert calls == []  # SUB_MAX_AGE gate respected


def test_fetch_subscription_force_refetches_fresh_cache(tmp_path, monkeypatch):
    calls = _fresh_sub_cache(tmp_path, monkeypatch)
    servers = happmeta.fetch_subscription("1", "https://x/1", force=True)
    assert [s["remarks"] for s in servers] == ["Fetched"]
    assert len(calls) == 1  # fresh cache re-fetched under the forced path


def test_update_subscriptions_threads_force_through(tmp_path, monkeypatch):
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    seen = []
    monkeypatch.setattr(
        happmeta,
        "_fetch_subscription",
        lambda sub_id, url, force: seen.append(force) or ([], None),
    )
    happmeta.update_subscriptions(force=True)
    assert seen == [True]
    seen.clear()
    happmeta.update_subscriptions()
    assert seen == [False]  # default keeps the staleness gate


def test_server_params_and_ping_cache(tmp_path, monkeypatch):
    server = {
        "remarks": "ee",
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {"vnext": [{"address": "est.example.com", "port": 8443}]},
                "streamSettings": {"network": "tcp", "security": "reality"},
            }
        ],
    }
    _fake_providers(monkeypatch, tmp_path, {"1": {"name": "P", "url": "https://x/1"}})
    monkeypatch.setattr(happmeta, "fetch_subscription", lambda sub_id, url: [server])
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")

    params = happmeta.server_params("ee")
    assert params["host"] == "est.example.com"
    assert params["network"] == "tcp"

    ping_file = tmp_path / "ping.json"
    monkeypatch.setattr(happmeta, "PING_CACHE", ping_file)
    assert happmeta.ping_ms("ee") is None
    ping_file.write_text(json.dumps({"ee": {"ms": 42.0, "at": time.time()}}))
    assert happmeta.ping_ms("ee") == 42.0
    assert "42 ms" in happmeta.server_info_suffix("ee")
    assert happmeta.server_info_suffix("ee").startswith("✓ ")
    # standard vless/tcp/reality tuple is omitted; host is not shown (too long)
    assert "vless" not in happmeta.server_info_suffix("ee")
    assert "example.com" not in happmeta.server_info_suffix("ee")


def test_server_info_suffix_availability(tmp_path, monkeypatch):
    """Happ GUI metaphor: ✓ reachable, ✗ fresh failure, unmarked when unknown."""
    ping_file = tmp_path / "ping.json"
    monkeypatch.setattr(happmeta, "PING_CACHE", ping_file)
    now = time.time()
    ping_file.write_text(
        json.dumps(
            {
                "up": {"ms": 42.0, "at": now},
                "down": {"ms": None, "at": now},  # measured but unreachable
                "stale": {"ms": 1.0, "at": now - 99999},
            }
        )
    )
    monkeypatch.setattr(happmeta, "server_params", lambda name: None)
    assert happmeta.server_info_suffix("up") == "✓ 42 ms"
    assert happmeta.server_info_suffix("down") == "⛔"
    assert happmeta.server_info_suffix("stale") == ""
    assert happmeta.server_info_suffix("absent") == ""


def test_ping_cache_expiry(tmp_path, monkeypatch):
    ping_file = tmp_path / "ping.json"
    monkeypatch.setattr(happmeta, "PING_CACHE", ping_file)
    ping_file.write_text(json.dumps({"x": {"ms": 42.0, "at": time.time() - 99999}}))
    assert happmeta.ping_ms("x") is None


def test_provider_ping_summary(tmp_path, monkeypatch):
    ping_file = tmp_path / "ping.json"
    monkeypatch.setattr(happmeta, "PING_CACHE", ping_file)
    now = time.time()
    ping_file.write_text(
        json.dumps(
            {
                "fresh10": {"ms": 10.0, "at": now},
                "fresh20": {"ms": 20.0, "at": now},
                "fresh30": {"ms": 30.0, "at": now},
                "stale": {"ms": 5.0, "at": now - 99999},
                "null_ms": {"ms": None, "at": now},  # measured but unreachable
            }
        )
    )
    # median over the three fresh pings; stale/absent/null entries don't count
    assert happmeta.provider_ping_summary(["fresh10", "fresh20", "fresh30"]) == "✓ 3/3 · ⌀20ms"
    assert happmeta.provider_ping_summary(["fresh10", "fresh20", "stale", "absent"]) == (
        "✓ 2/4 · ⌀15ms"
    )
    # a server answered with ms=None: reachable count excludes it
    assert happmeta.provider_ping_summary(["null_ms"]) is None
    # nothing fresh at all -> no suffix
    assert happmeta.provider_ping_summary(["stale", "absent"]) is None


def test_fetch_subscription_cache_url_revalidation(tmp_path, monkeypatch):
    """After a token rotation a fresh cache record fetched with the old url
    must be treated as stale (refetch); legacy records without "url" still
    count as fresh."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    headers_file = tmp_path / "headers.json"
    headers_file.write_text(json.dumps({"User-Agent": "Happ/1.0"}))
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)

    class FakeResp:
        def __init__(self, remark):
            self._remark = remark

        def read(self, size=-1):
            return json.dumps([{"remarks": self._remark, "outbounds": [{}]}]).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    # fresh record, mismatched url -> refetch happens, new servers returned
    (tmp_path / "subscription-1.json").write_text(
        json.dumps({"at": time.time(), "url": "https://x/old", "servers": [{"remarks": "old"}]})
    )
    monkeypatch.setattr(happmeta, "_open_https", lambda req, timeout: FakeResp("new"))
    servers = happmeta.fetch_subscription("1", "https://x/new")
    assert [s["remarks"] for s in servers] == ["new"]

    # legacy record without "url" -> still fresh, no refetch (urlopen unused)
    (tmp_path / "subscription-2.json").write_text(
        json.dumps({"at": time.time(), "servers": [{"remarks": "legacy"}]})
    )
    monkeypatch.setattr(
        happmeta,
        "_open_https",
        lambda req, timeout: (_ for _ in ()).throw(AssertionError("refetched legacy")),
    )
    servers = happmeta.fetch_subscription("2", "https://x/new")
    assert [s["remarks"] for s in servers] == ["legacy"]


def test_fetch_subscription_keeps_info_on_headerless_refresh(tmp_path, monkeypatch):
    """A successful refresh whose panel omits the info headers must not
    delete the previously cached info."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    headers_file = tmp_path / "headers.json"
    headers_file.write_text(json.dumps({"User-Agent": "Happ/1.0"}))
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)

    info = {"download": 1973660012446, "total": 0, "expire": 1797232846, "title": "t"}
    (tmp_path / "subscription-1.json").write_text(
        json.dumps(
            {
                "at": time.time() - 9999,  # stale, forces refetch
                "url": "https://x/sub",
                "servers": [{"remarks": "old"}],
                "info": info,
            }
        )
    )

    class FakeResp:
        def read(self, size=-1):
            return json.dumps([{"remarks": "new", "outbounds": [{}]}]).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(happmeta, "_open_https", lambda req, timeout: FakeResp())
    happmeta.fetch_subscription("1", "https://x/sub")
    kept = happmeta.subscription_info("1")
    assert kept == info


def test_subscription_cache_paths_hash_unsafe_ids_without_collisions(tmp_path, monkeypatch):
    from happ import subscriptions as happ_subscriptions

    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)

    slash = happ_subscriptions._sub_cache_path("a/b")
    question = happ_subscriptions._sub_cache_path("a?b")
    traversal = happ_subscriptions._sub_cache_path("../x")

    assert slash != question
    assert slash == happ_subscriptions._sub_cache_path("a/b")
    assert slash.name == f"subscription-unsafe-{hashlib.sha256(b'a/b').hexdigest()}.json"
    assert traversal.parent == tmp_path
    assert all(path.parent == tmp_path for path in (slash, question, traversal))


@pytest.mark.parametrize("sub_id", ["1", "h0123456789", "uuid-like_42", "подписка"])
def test_subscription_cache_paths_keep_safe_ids(tmp_path, monkeypatch, sub_id):
    from happ import subscriptions as happ_subscriptions

    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)

    assert happ_subscriptions._sub_cache_path(sub_id) == tmp_path / f"subscription-{sub_id}.json"


def test_invalid_cache_record_servers_never_escape_as_a_string(tmp_path, monkeypatch):
    from happ import subscriptions as happ_subscriptions

    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    (tmp_path / "subscription-1.json").write_text(
        json.dumps({"at": time.time(), "url": "https://x/1", "servers": "broken"})
    )

    assert happmeta.fetch_subscription_cached("1") == []
    assert happ_subscriptions._sub_cache_fresh("1", "https://x/1") is False


def test_fetch_subscription_non_dict_cache_returns_empty(tmp_path, monkeypatch):
    """A truthy non-dict JSON cache (e.g. "1") must not crash the menu path
    with AttributeError when the fetch fails and the stale-cache tail runs."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    cache_path = tmp_path / "subscription-1.json"
    cache_path.write_text("1")
    headers_file = tmp_path / "headers.json"
    headers_file.write_text('{"User-Agent": "Happ/1.0"}')
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)
    monkeypatch.setattr(
        happmeta,
        "_open_https",
        lambda req, timeout: (_ for _ in ()).throw(OSError("network down")),
    )
    assert happmeta.fetch_subscription("1", "https://x/1") == []


# ── Panel card info (traffic / expiry / title from response headers) ──────────


class _InfoResp:
    """Fake urlopen response with real-ish headers."""

    def __init__(self, headers: email.message.Message):
        self.headers = headers

    def read(self, size=-1):
        return json.dumps([{"remarks": "S", "outbounds": [{}]}]).encode()[:size]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_fetch_env(tmp_path, monkeypatch, headers):
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    headers_file = tmp_path / "headers.json"
    headers_file.write_text('{"User-Agent": "Happ/1.0"}')
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)
    monkeypatch.setattr(happmeta, "_open_https", lambda req, timeout: _InfoResp(headers))


def test_fetch_subscription_stores_parsed_info(tmp_path, monkeypatch):
    """Both panel headers are captured: userinfo key=value parsed, base64
    profile-title decoded; subscription_info reads them back from cache."""
    headers = email.message.Message()
    headers["Subscription-Userinfo"] = (
        "upload=0; download=1973660012446; total=0; expire=1797232846"
    )
    headers["Profile-Title"] = "base64:cHJvdmlkZXJfZF9ib3Q="
    _patch_fetch_env(tmp_path, monkeypatch, headers)

    servers = happmeta.fetch_subscription("7", "https://x/1")
    assert [s["remarks"] for s in servers] == ["S"]
    assert happmeta.subscription_info("7") == {
        "upload": 0,
        "download": 1973660012446,
        "total": 0,
        "expire": 1797232846,
        "title": "provider_d_bot",
    }


def test_fetch_subscription_tolerates_malformed_info(tmp_path, monkeypatch):
    """Garbage values drop to None, valid siblings survive, nothing raises."""
    headers = email.message.Message()
    headers["Subscription-Userinfo"] = "upload=abc; download=5; expire;"
    _patch_fetch_env(tmp_path, monkeypatch, headers)

    happmeta.fetch_subscription("7", "https://x/1")
    info = happmeta.subscription_info("7")
    assert info["upload"] is None
    assert info["download"] == 5
    assert info["expire"] is None
    assert info["title"] is None


def test_fetch_subscription_without_info_headers(tmp_path, monkeypatch):
    """No panel headers -> no 'info' record; subscription_info -> None."""
    _patch_fetch_env(tmp_path, monkeypatch, email.message.Message())
    happmeta.fetch_subscription("7", "https://x/1")
    record = json.loads((tmp_path / "subscription-7.json").read_text())
    assert "info" not in record
    assert happmeta.subscription_info("7") is None


def test_subscription_info_absent_and_malformed(tmp_path, monkeypatch):
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    assert happmeta.subscription_info("nope") is None  # no cache file at all
    (tmp_path / "subscription-1.json").write_text(
        json.dumps({"at": 1, "servers": [], "info": "not-a-dict"})
    )
    assert happmeta.subscription_info("1") is None


def test_fmt_traffic_limit_expire():
    assert happmeta.fmt_traffic(1973660012446) == "1838 GB"
    assert happmeta.fmt_traffic(None) == "?"
    assert happmeta.fmt_traffic("garbage") == "?"
    assert happmeta.fmt_traffic(-5) == "?"  # garbage counter from a panel
    assert happmeta.fmt_traffic(2**30 // 2) == "0.5 GB"
    assert happmeta.fmt_limit(0) == "∞"  # 0 means unlimited
    assert happmeta.fmt_limit(None) == "∞"
    assert happmeta.fmt_limit(2**40) == "1024 GB"
    assert happmeta.fmt_expire(1797232846) == "14.12.2026"
    assert happmeta.fmt_expire(None) == "?"
    assert happmeta.fmt_expire(10**30) == "?"  # out of range must not raise


_CLASH = [
    {"name": "🇩🇪 Germany", "provider_id": "1", "provider_name": "P1", "config": {"remarks": "a"}},
    {"name": "🇩🇪 Germany", "provider_id": "2", "provider_name": "P2", "config": {"remarks": "b"}},
]


def test_match_server_picks_requested_provider_on_name_clash():
    assert happmeta.match_server("🇩🇪 Germany", _CLASH, provider_id="2") is _CLASH[1]
    assert happmeta.match_server("🇩🇪 Germany", _CLASH, provider_id="1") is _CLASH[0]


def test_match_server_without_provider_keeps_first_match():
    assert happmeta.match_server("🇩🇪 Germany", _CLASH) is _CLASH[0]


def test_match_server_unknown_provider_falls_back_to_name():
    # a subscription can vanish/re-key after connecting — still find the server
    assert happmeta.match_server("🇩🇪 Germany", _CLASH, provider_id="gone") is _CLASH[0]


def test_resolve_config_uses_requested_provider(tmp_path, monkeypatch):
    a = {"remarks": "S", "outbounds": [{"protocol": "vless", "tag": "proxy", "x": "a"}]}
    b = {"remarks": "S", "outbounds": [{"protocol": "vless", "tag": "proxy", "x": "b"}]}
    _fake_providers(
        monkeypatch,
        tmp_path,
        {"1": {"name": "P1", "url": "https://x/1"}, "2": {"name": "P2", "url": "https://x/2"}},
    )
    monkeypatch.setattr(
        happmeta, "fetch_subscription", lambda sub_id, url: [a] if sub_id == "1" else [b]
    )
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    cfg = happmeta.resolve_config("S", provider_id="2")
    assert any(o.get("x") == "b" for o in cfg["outbounds"])


_HYSTERIA_BALANCER = {
    "remarks": "DE+",
    "outbounds": [
        {
            "protocol": "hysteria",
            "tag": "DE-1",
            "settings": {"address": "203.0.113.10", "port": 36106, "version": 2},
            "streamSettings": {"network": "hysteria", "security": "tls"},
        },
        {
            "protocol": "hysteria",
            "tag": "DE-2",
            "settings": {"address": "de2.example.com", "port": 443, "version": 2},
            "streamSettings": {"network": "hysteria", "sockopt": {"tcpFastOpen": True}},
        },
        {"protocol": "freedom", "tag": "direct"},
        {"protocol": "blackhole", "tag": "block"},
    ],
    "routing": {
        "balancers": [{"tag": "auto", "selector": ["DE-1", "DE-2"]}],
        "rules": [{"balancerTag": "auto", "network": "tcp,udp", "type": "field"}],
    },
}


def test_outbound_target_understands_flat_settings_address():
    # hysteria (and other newer outbounds) keep address/port at settings' top level
    assert happmeta._outbound_target(_HYSTERIA_BALANCER) == ("203.0.113.10", 36106)


def test_server_endpoints_lists_every_balancer_member():
    assert happmeta.server_endpoints_of(_HYSTERIA_BALANCER) == [
        ("203.0.113.10", 36106),
        ("de2.example.com", 443),
    ]


def test_build_runtime_config_marks_only_proxy_outbounds_for_killswitch():
    cfg = happmeta.build_runtime_config(_HYSTERIA_BALANCER)
    by_tag = {o["tag"]: o for o in cfg["outbounds"]}
    mark = happmeta.KILLSWITCH_MARK
    assert by_tag["DE-1"]["streamSettings"]["sockopt"]["mark"] == mark
    # an existing sockopt keeps its other keys
    assert by_tag["DE-2"]["streamSettings"]["sockopt"] == {"tcpFastOpen": True, "mark": mark}
    # split-tunnel "direct" stays unmarked: the killswitch blocks it by design
    assert "mark" not in by_tag["direct"].get("streamSettings", {}).get("sockopt", {})
    assert "streamSettings" not in by_tag["block"]
    # bootstrapping a domain-based server address gets a marked freedom
    # outbound so the killswitch can't break it
    assert by_tag["dns-direct"]["protocol"] == "freedom"
    assert by_tag["dns-direct"]["streamSettings"]["sockopt"]["mark"] == mark
    rule = next(r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "dns-direct")
    assert rule["inboundTag"] == [happmeta.DNS_BOOTSTRAP_TAG]


def test_build_runtime_config_chains_dns_out_through_existing_proxy_tag():
    # balancer configs have no "proxy" tag — chaining through it would point
    # at nothing; use the first real proxy outbound instead
    cfg = happmeta.build_runtime_config(_HYSTERIA_BALANCER)
    dns_out = next(o for o in cfg["outbounds"] if o["tag"] == "dns-out")
    assert dns_out["streamSettings"]["sockopt"]["dialerProxy"] == "DE-1"
    assert "proxySettings" not in dns_out  # removed in xray 26.x: refuses to start


def test_subscription_targets_from_provider_urls(tmp_path, monkeypatch):
    _fake_providers(
        monkeypatch,
        tmp_path,
        {
            "1": {"name": "P1", "url": "https://sub.example.ru/u/TOKEN"},
            "2": {"name": "P2", "url": "https://sub.example.com:8443/x"},
            "3": {"name": "Captured", "url": None},
        },
    )
    assert happmeta.subscription_targets() == [
        ("P1", "sub.example.ru", 443),
        ("P2", "sub.example.com", 8443),
    ]


def _dns_rules(cfg):
    return [r for r in cfg["routing"]["rules"] if r.get("outboundTag") == "dns-direct"]


def test_app_dns_is_never_routed_direct():
    """xray's resolver used to go dns-in -> dns-direct: every app lookup
    (tun:53 -> dns-out -> built-in DNS) left via the real NIC from the real
    IP — DNS leak test showed a Russian Cloudflare node behind a DE exit.
    dns-in must follow app traffic (tunnel or balancer); only the bootstrap
    tag may go direct."""
    cfg = happmeta.build_runtime_config(_HYSTERIA_BALANCER)
    assert cfg["dns"]["tag"] == "dns-in"
    dns_in = [r for r in cfg["routing"]["rules"] if "dns-in" in (r.get("inboundTag") or [])]
    assert dns_in == [{"inboundTag": ["dns-in"], "balancerTag": "auto"}]
    assert all(r["inboundTag"] == [happmeta.DNS_BOOTSTRAP_TAG] for r in _dns_rules(cfg))


def test_domain_server_addresses_bootstrap_direct_via_tagged_resolver():
    server_cfg = {
        **_HYSTERIA_BALANCER,  # DE-1 is an IP, DE-2 is de2.example.com
        "dns": {"servers": ["https://1.1.1.1/dns-query", "8.8.8.8"], "queryStrategy": "UseIPv4"},
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    boot = cfg["dns"]["servers"][0]
    assert boot["tag"] == happmeta.DNS_BOOTSTRAP_TAG
    assert boot["domains"] == ["full:de2.example.com"]  # never the IP member
    assert boot["skipFallback"] is True  # other names must not fall back to it
    assert boot["address"] == "https://1.1.1.1/dns-query"  # subscription's own resolver
    assert cfg["dns"]["servers"][1:] == ["https://1.1.1.1/dns-query", "8.8.8.8"]
    assert cfg["dns"]["queryStrategy"] == "UseIPv4"
    # the bootstrap rule precedes every subscription rule
    rules = cfg["routing"]["rules"]
    assert rules.index(_dns_rules(cfg)[0]) < len(happmeta.LOCAL_ROUTING_RULES)


def test_ip_only_servers_need_no_bootstrap_resolver():
    server_cfg = {
        "remarks": "ip",
        "outbounds": [
            {
                "protocol": "hysteria",
                "tag": "proxy",
                "settings": {"address": "198.51.100.1", "port": 443, "version": 2},
            }
        ],
        "dns": {"servers": ["8.8.8.8"]},
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    assert cfg["dns"]["servers"] == ["8.8.8.8"]


def test_bootstrap_resolver_skips_domain_restricted_and_hostname_resolvers():
    server_cfg = {
        **_HYSTERIA_BALANCER,
        "dns": {
            "servers": [
                {"address": "https://77.88.8.8/dns-query", "domains": ["regexp:.*\\.ru$"]},
                "https://dns.google/dns-query",  # needs resolving itself
                {"address": "1.0.0.1", "port": 53},
            ]
        },
    }
    boot = happmeta.build_runtime_config(server_cfg)["dns"]["servers"][0]
    assert boot["address"] == "1.0.0.1"


def test_bootstrap_resolver_falls_back_when_subscription_has_none():
    boot = happmeta.build_runtime_config(_HYSTERIA_BALANCER)["dns"]["servers"][0]
    assert boot["address"] == happmeta.DNS_BOOTSTRAP_FALLBACK


# Provider B's real shape: its own resolvers pinned direct by a subscription rule
_SUB_DNS_DIRECT = {
    "remarks": "🇩🇪 Германия 1",
    "outbounds": [
        {
            "protocol": "vless",
            "tag": "proxy",
            "settings": {"vnext": [{"address": "203.0.113.5", "port": 443}]},
        },
        {
            "protocol": "vless",
            "tag": "bs",
            "settings": {"vnext": [{"address": "203.0.113.6", "port": 443}]},
        },
        {"protocol": "freedom", "tag": "direct"},
    ],
    "dns": {"servers": ["1.1.1.1", "1.0.0.1"]},
    "routing": {
        "balancers": [{"tag": "AUTO", "selector": ["proxy"], "fallbackTag": "bs"}],
        "rules": [
            {"ip": ["1.1.1.1", "1.0.0.1"], "ruleTag": "DNS_DIRECT", "outboundTag": "direct"},
            {"domain": ["regexp:[.]ru$"], "outboundTag": "direct"},
            {"type": "field", "network": "tcp,udp", "balancerTag": "AUTO"},
        ],
    },
}


def _dns_in_rules(cfg):
    return [r for r in cfg["routing"]["rules"] if r.get("inboundTag") == ["dns-in"]]


def test_tunnel_dns_overrides_subscription_rules_that_send_dns_direct():
    """Germany 1 (Provider B) leaked: its DNS_DIRECT rule sent xray's lookups
    to 1.1.1.1 straight out the real NIC (DNS leak test: Cloudflare RU +
    the ISP's MSK-IX resolver). In tunnel mode dns-in gets its own rule,
    ahead of every subscription rule, to the subscription's own catch-all."""
    cfg = happmeta.build_runtime_config(_SUB_DNS_DIRECT)
    (rule,) = _dns_in_rules(cfg)
    assert rule == {"inboundTag": ["dns-in"], "balancerTag": "AUTO"}
    rules = cfg["routing"]["rules"]
    first_sub = next(i for i, r in enumerate(rules) if r.get("ruleTag") == "DNS_DIRECT")
    assert rules.index(rule) < first_sub


def test_subscription_dns_mode_keeps_the_providers_dns_routing():
    cfg = happmeta.build_runtime_config(_SUB_DNS_DIRECT, tunnel_dns=False)
    assert _dns_in_rules(cfg) == []


def test_tunnel_dns_target_without_subscription_catch_all_is_our_proxy_catch_all():
    cfg = happmeta.build_runtime_config(
        {"remarks": "x", "outbounds": [{"protocol": "vless", "tag": "proxy"}]}
    )
    assert _dns_in_rules(cfg) == [{"inboundTag": ["dns-in"], "outboundTag": "proxy"}]


def test_tunnel_dns_never_targets_a_direct_catch_all():
    # a whitelist-style subscription whose default route is direct must not
    # take DNS along — tunnel it through the first real proxy instead
    server_cfg = {
        "remarks": "wl",
        "outbounds": [
            {"protocol": "vless", "tag": "wl-a"},
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {"rules": [{"network": "tcp,udp", "outboundTag": "direct"}]},
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    assert _dns_in_rules(cfg) == [{"inboundTag": ["dns-in"], "outboundTag": "wl-a"}]


def test_tunnel_dns_ignores_inbound_restricted_rules_as_catch_all():
    # {"inboundTag": ["socks","http"], ...} never matches dns-in (or tun-in)
    server_cfg = {
        "remarks": "lb",
        "outbounds": [{"protocol": "vless", "tag": "candidate"}],
        "routing": {
            "balancers": [{"tag": "ENTRY", "selector": ["candidate"]}],
            "rules": [{"inboundTag": ["socks", "http"], "balancerTag": "ENTRY"}],
        },
    }
    cfg = happmeta.build_runtime_config(server_cfg)
    assert _dns_in_rules(cfg) == [{"inboundTag": ["dns-in"], "outboundTag": "proxy"}]


def _runtime_balancers(balancers):
    cfg = {"outbounds": [{"protocol": "vless", "tag": "a"}], "routing": {"balancers": balancers}}
    return happmeta.build_runtime_config(cfg)["routing"]["balancers"]


def test_balancer_strategy_written_as_settings_is_moved_to_strategy():
    """xray ignores a balancer's "settings" key: leastPing written there ran as random."""
    [b] = _runtime_balancers([{"tag": "E", "selector": ["a"], "settings": {"type": "leastPing"}}])
    assert b == {"tag": "E", "selector": ["a"], "strategy": {"type": "leastPing"}}


def test_balancer_settings_extras_become_strategy_settings():
    [b] = _runtime_balancers(
        [{"tag": "E", "selector": ["a"], "settings": {"type": "leastLoad", "maxRTT": "3s"}}]
    )
    assert b["strategy"] == {"type": "leastLoad", "settings": {"maxRTT": "3s"}}
    assert "settings" not in b


def test_a_real_balancer_strategy_is_left_alone():
    real = {
        "tag": "E",
        "selector": ["a"],
        "strategy": {"type": "random"},
        "settings": {"type": "x"},
    }
    plain = {"tag": "F", "selector": ["a"]}
    assert _runtime_balancers([dict(real), dict(plain)]) == [real, plain]


def _sent_headers(tmp_path, monkeypatch, captured):
    """Headers fetch_subscription() sends, with/without a captured file."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    headers_file = tmp_path / "headers.json"
    if captured is not None:
        headers_file.write_text(json.dumps(captured))
    monkeypatch.setattr(happmeta, "HEADERS_FILE", headers_file)
    sent = []

    class FakeResp:
        def read(self, size=-1):
            return json.dumps([{"remarks": "S", "outbounds": [{}]}]).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout):
        sent.append(dict(req.header_items()))
        return FakeResp()

    monkeypatch.setattr(happmeta, "_open_https", urlopen)
    servers = happmeta.fetch_subscription("1", "https://x/1")
    assert [s["remarks"] for s in servers] == ["S"]
    return sent[0]


def test_fetch_subscription_defaults_to_happ_user_agent(tmp_path, monkeypatch):
    """No captured headers must still fetch: panels key the full JSON on the
    Happ UA, a plain urllib UA gets a text stub."""
    monkeypatch.setattr(happmeta, "happ_version", lambda: "4.6.0")
    monkeypatch.setattr(happmeta, "happ_hwid", lambda: "bf6fa2d1")
    sent = _sent_headers(tmp_path, monkeypatch, None)
    assert sent == {"User-agent": "Happ/4.6.0", "X-hwid": "bf6fa2d1"}
    assert not happmeta.has_headers()


def test_fetch_subscription_prefers_captured_headers(tmp_path, monkeypatch):
    sent = _sent_headers(tmp_path, monkeypatch, {"User-Agent": "Happ/9.9", "X-Hwid": "abc"})
    assert sent == {"User-agent": "Happ/9.9", "X-hwid": "abc"}
    assert happmeta.has_headers()


@pytest.mark.parametrize(
    ("stdout", "version"),
    [
        ("/usr/bin/happ is owned by happ-desktop-bin 4.5.2-1\n", "4.5.2"),
        ("/usr/bin/happ is owned by happ-bin 1:4.6.0.1-3\n", "4.6.0.1"),  # epoch
        ("", happmeta.HAPP_VERSION_FALLBACK),  # not owned / no pacman output
        ("error: No package owns /usr/bin/happ\n", happmeta.HAPP_VERSION_FALLBACK),
    ],
)
def test_happ_version_from_owning_package(monkeypatch, stdout, version):
    happmeta.happ_version.cache_clear()
    monkeypatch.setattr(
        happmeta.subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=stdout, stderr=""),
    )
    assert happmeta.happ_version() == version
    happmeta.happ_version.cache_clear()


def test_happ_version_without_pacman(monkeypatch):
    happmeta.happ_version.cache_clear()

    def missing(*a, **kw):
        raise FileNotFoundError("pacman")

    monkeypatch.setattr(happmeta.subprocess, "run", missing)
    assert happmeta.happ_version() == happmeta.HAPP_VERSION_FALLBACK
    happmeta.happ_version.cache_clear()


def test_happ_hwid_is_the_machine_id(tmp_path, monkeypatch):
    """Happ's X-HWID is QSysInfo::machineUniqueId() — the raw machine id
    (checked against the HWID Happ's GUI shows) — so we stay the same device."""
    machine_id = tmp_path / "machine-id"
    machine_id.write_text("0123456789abcdef0123456789abcdef\n")
    monkeypatch.setattr(happmeta, "MACHINE_ID_FILES", (tmp_path / "missing", machine_id))
    monkeypatch.setattr(happmeta, "happ_version", lambda: "4.5.2")
    happmeta.happ_hwid.cache_clear()
    try:
        assert happmeta.default_headers() == {
            "User-Agent": "Happ/4.5.2",
            "X-HWID": "0123456789abcdef0123456789abcdef",
        }
        monkeypatch.setattr(happmeta, "MACHINE_ID_FILES", (tmp_path / "missing",))
        happmeta.happ_hwid.cache_clear()
        assert happmeta.default_headers() == {"User-Agent": "Happ/4.5.2"}
    finally:
        happmeta.happ_hwid.cache_clear()


def _vless(address):
    return {"protocol": "vless", "settings": {"vnext": [{"address": address, "port": 443}]}}


_FREEDOM = {"protocol": "freedom"}
_BLACKHOLE = {"protocol": "blackhole"}


@pytest.mark.parametrize(
    ("outbounds", "stub"),
    [
        ([_FREEDOM, _BLACKHOLE], True),  # Provider C "Client not supported"
        ([_vless("0.0.0.0"), _FREEDOM, _BLACKHOLE], True),  # Provider B device limit
        ([_vless("198.18.0.1"), _FREEDOM], True),  # Provider D
        ([_vless("127.0.0.1")], False),  # a local test server is real
        ([_vless("203.0.113.40"), _FREEDOM], False),
        ([_vless("nl.example.net"), {"protocol": "dns"}], False),  # hostname
        ([{"protocol": "hysteria", "settings": {"address": "1.2.3.4", "port": 8443}}], False),
        ([{"protocol": "loopback"}, _vless("0.0.0.0"), _vless("5.6.7.8")], False),  # balancer
        # a format we can't parse is never hidden
        ([{"protocol": "wireguard", "settings": {"peers": [{"endpoint": "1.2.3.4:5"}]}}], False),
    ],
)
def test_is_stub_server(outbounds, stub):
    assert happmeta.is_stub_server({"remarks": "x", "outbounds": outbounds}) is stub


def _fetch_with_response(tmp_path, monkeypatch, response, cached=None):
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    monkeypatch.setattr(happmeta, "HEADERS_FILE", tmp_path / "headers.json")
    if cached is not None:
        (tmp_path / "subscription-1.json").write_text(json.dumps(cached))

    class FakeResp:
        def read(self, size=-1):
            return json.dumps(response).encode()[:size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(happmeta, "_open_https", lambda req, timeout: FakeResp())
    return happmeta.fetch_subscription("1", "https://x/1", force=True)


_STUBS = [
    {"remarks": "📱 Достигнут лимит устройств: 4", "outbounds": [_vless("0.0.0.0")]},
    {"remarks": "💬 Удалите лишнее устройство", "outbounds": [_vless("0.0.0.0")]},
]


def test_stub_answer_keeps_last_servers_and_records_why(tmp_path, monkeypatch):
    real = {"remarks": "🇩🇪 DE", "outbounds": [_vless("5.6.7.8")]}
    cached = {"at": 1, "url": "https://x/1", "servers": [real]}
    servers = _fetch_with_response(tmp_path, monkeypatch, _STUBS, cached)
    assert [s["remarks"] for s in servers] == ["🇩🇪 DE"]
    record = json.loads((tmp_path / "subscription-1.json").read_text())
    assert [s["remarks"] for s in record["servers"]] == ["🇩🇪 DE"]
    assert happmeta.subscription_rejection("1") == [s["remarks"] for s in _STUBS]


def test_stub_answer_without_cache_lists_nothing(tmp_path, monkeypatch):
    assert _fetch_with_response(tmp_path, monkeypatch, _STUBS) == []
    assert happmeta.subscription_rejection("1")[0].startswith("📱")


def test_stub_rows_dropped_from_a_real_answer(tmp_path, monkeypatch):
    response = [
        {"remarks": "ℹ️ Traffic 6 GB", "outbounds": [_FREEDOM]},
        {"remarks": "🇩🇪 DE", "outbounds": [_vless("5.6.7.8")]},
    ]
    servers = _fetch_with_response(tmp_path, monkeypatch, response)
    assert [s["remarks"] for s in servers] == ["🇩🇪 DE"]
    assert happmeta.subscription_rejection("1") == []


def test_all_servers_hides_stubs_from_old_caches(tmp_path, monkeypatch):
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    monkeypatch.setattr(happmeta, "XRAY_CONFIGS", tmp_path / "none.json")
    monkeypatch.setattr(
        happmeta, "providers", lambda: {"1": {"name": "Provider C", "url": "https://x/1"}}
    )
    (tmp_path / "subscription-1.json").write_text(
        json.dumps(
            {
                "at": 1,
                "url": "https://x/1",
                "servers": [
                    {"remarks": "⚠️ Клиент не поддерживается", "outbounds": [_FREEDOM]},
                    {"remarks": "🇩🇪 DE", "outbounds": [_vless("5.6.7.8")]},
                ],
            }
        )
    )
    names = [s["name"] for s in happmeta.all_servers(allow_fetch=False)]
    assert names == ["🇩🇪 DE"]


class _Resp:
    def __init__(self, servers):
        self._body = json.dumps(servers).encode()

    def read(self, size=-1):
        return self._body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _scripted_urlopen(monkeypatch, tmp_path, answers, cached=None):
    """urlopen that plays `answers` in order (an Exception is raised)."""
    monkeypatch.setattr(happmeta, "SUB_CACHE_DIR", tmp_path)
    monkeypatch.setattr(happmeta, "HEADERS_FILE", tmp_path / "headers.json")
    if cached is not None:
        (tmp_path / "subscription-1.json").write_text(json.dumps(cached))
    calls = []

    def urlopen(req, timeout):
        answer = answers[len(calls)]
        calls.append(req)
        if isinstance(answer, Exception):
            raise answer
        return _Resp(answer)

    monkeypatch.setattr(happmeta, "_open_https", urlopen)
    return calls


_REAL = [{"remarks": "🇩🇪 DE", "outbounds": [_vless("5.6.7.8")]}]


def test_fetch_retries_once_after_a_timeout(tmp_path, monkeypatch):
    """OK's panel hung twice for 15-20 s, then answered in 0.4 s."""
    calls = _scripted_urlopen(monkeypatch, tmp_path, [TimeoutError("timed out"), _REAL])
    assert happmeta._fetch_subscription("1", "https://x/1", True) == (_REAL, None)
    assert len(calls) == 2


def test_fetch_gives_up_after_two_timeouts_and_keeps_the_cache(tmp_path, monkeypatch):
    cached = {"at": 1, "url": "https://x/1", "servers": _REAL}
    err = happmeta.urllib.request.URLError(TimeoutError("timed out"))
    calls = _scripted_urlopen(monkeypatch, tmp_path, [err, err], cached)
    assert happmeta._fetch_subscription("1", "https://x/1", True) == (_REAL, "timed out")
    assert len(calls) == 2


def test_fetch_does_not_retry_a_client_error(tmp_path, monkeypatch):
    err = happmeta.urllib.request.HTTPError("https://x/1", 404, "Not Found", None, None)
    calls = _scripted_urlopen(monkeypatch, tmp_path, [err, _REAL])
    assert happmeta._fetch_subscription("1", "https://x/1", True) == ([], "HTTP 404")
    assert len(calls) == 1


def test_update_subscriptions_reports_what_did_not_update(tmp_path, monkeypatch):
    _fake_providers(
        monkeypatch,
        tmp_path,
        {
            "1": {"name": "OK", "url": "https://x/1"},
            "2": {"name": "Provider B", "url": "https://x/2"},
            "3": {"name": "Provider C", "url": "https://x/3"},
        },
    )
    timeout = TimeoutError("timed out")
    _scripted_urlopen(monkeypatch, tmp_path, [timeout, timeout, _STUBS, _REAL])
    assert happmeta.update_subscriptions(force=True) == {
        "OK": "timed out",
        "Provider B": "📱 Достигнут лимит устройств: 4",
    }


_ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
happ-xray\t00000000\t00000000\t0001\t0\t0\t1\t00000000\t0\t0\t0
wlp5s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
enp3s0\t00000000\t0101A8C0\t0002\t0\t0\t100\t00000000\t0\t0\t0
wlp5s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
"""


def _fake_net(tmp_path, monkeypatch, routes=_ROUTES):
    route = tmp_path / "route"
    route.write_text(routes)
    monkeypatch.setattr(happmeta, "ROUTE_TABLE", route)
    for iface, link_type in (("happ-xray", "65534"), ("wlp5s0", "1"), ("enp3s0", "1")):
        (tmp_path / "net" / iface).mkdir(parents=True)
        (tmp_path / "net" / iface / "type").write_text(link_type + "\n")
    monkeypatch.setattr(happmeta, "SYS_NET", tmp_path / "net")


def test_uplink_interface_skips_the_tunnel_default_route(tmp_path, monkeypatch):
    """happ-xray's metric-1 default wins the routing, but it's a tunnel
    (ARPHRD_NONE); enp3s0's route is down (no RTF_UP) — wlp5s0 it is."""
    _fake_net(tmp_path, monkeypatch)
    assert happmeta.uplink_interface() == "wlp5s0"


def test_uplink_interface_none_without_a_physical_default(tmp_path, monkeypatch):
    _fake_net(tmp_path, monkeypatch, _ROUTES.splitlines()[0] + "\n" + _ROUTES.splitlines()[1])
    assert happmeta.uplink_interface() is None
    monkeypatch.setattr(happmeta, "ROUTE_TABLE", tmp_path / "missing")
    assert happmeta.uplink_interface() is None


class _FakeSock:
    def __init__(self, log, fail=False):
        self.log, self.fail = log, fail

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def setsockopt(self, level, opt, value):
        self.log.append(("bind", value))

    def connect(self, addr):
        self.log.append(("connect", addr))
        if self.fail:
            raise TimeoutError


def _fake_ping_socket(monkeypatch, ip, fail=False):
    log = []
    monkeypatch.setattr(
        happmeta.socket,
        "getaddrinfo",
        lambda host, port, type: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))],
    )
    monkeypatch.setattr(happmeta.socket, "socket", lambda *a: _FakeSock(log, fail))
    return log


def test_measure_ping_goes_out_the_uplink_not_the_tunnel(monkeypatch):
    monkeypatch.setattr(happmeta, "uplink_interface", lambda: "wlp5s0")
    log = _fake_ping_socket(monkeypatch, "5.6.7.8")
    assert happmeta.measure_ping("srv.example", 443) is not None
    assert log == [("bind", b"wlp5s0"), ("connect", ("5.6.7.8", 443))] * 2


def test_measure_ping_unbound_without_uplink_and_none_on_failure(monkeypatch):
    monkeypatch.setattr(happmeta, "uplink_interface", lambda: None)
    monkeypatch.setattr(happmeta, "_measure_icmp", lambda *a: None)
    log = _fake_ping_socket(monkeypatch, "5.6.7.8", fail=True)
    assert happmeta.measure_ping("5.6.7.8", 443) is None
    assert log == [("connect", ("5.6.7.8", 443))] * 2


def test_parse_ping_rtt_linux_output():
    sample = (
        "PING 193.5.250.52 (193.5.250.52) from 192.168.1.23 wlp5s0: 56(84) bytes of data.\n"
        "64 bytes from 193.5.250.52: icmp_seq=1 ttl=52 time=36.464 ms\n\n"
        "--- 193.5.250.52 ping statistics ---\n"
        "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
        "rtt min/avg/max/mdev = 36.464/36.464/36.464/0.000 ms\n"
    )
    assert happmeta._parse_ping_rtt(sample) == 36.5


def test_measure_ping_icmp_when_tcp_fails(monkeypatch):
    monkeypatch.setattr(happmeta, "uplink_interface", lambda: "eth0")
    monkeypatch.setattr(happmeta, "_measure_tcp", lambda *a: None)

    def icmp(h, i):
        return 42.0 if h == "vpn.example" and i == "eth0" else None

    monkeypatch.setattr(happmeta, "_measure_icmp", icmp)
    assert happmeta.measure_ping("vpn.example", 51820) == 42.0


def test_measure_ping_ignores_a_fake_dns_answer(monkeypatch):
    """A hostname resolved by the tunnel's fake DNS has no real address."""
    log = _fake_ping_socket(monkeypatch, "198.18.0.7")
    assert happmeta.measure_ping("srv.example", 443) is None
    assert log == []
