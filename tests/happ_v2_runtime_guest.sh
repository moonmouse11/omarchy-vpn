#!/usr/bin/env bash
# Run only in a throwaway VM. All packet routing/filtering is in a fresh netns.
set -euo pipefail
[[ ${OMARCHY_VPN_DISPOSABLE_HAPP_PROBE:-} == 1 && $EUID == 0 ]] || exit 2
ROOT=/tmp/happ-v2-test
systemctl stop happd.service 2>/dev/null || true
mkdir -p /opt/happ /var/lib/happd
tar -xzf "$ROOT/runtime.tgz" -C /opt/happ
export PYTHONPATH="$ROOT/src"
exec unshare -mn bash -s <<'GUEST'
set -euo pipefail
mount --make-rprivate /
mount -t sysfs sysfs /sys
ip link set lo up
ip netns add fixture-server
ip link add uplink type veth peer name server-link
ip link set server-link netns fixture-server
ip addr add 10.77.0.2/24 dev uplink
ip link set uplink up
ip route add default via 10.77.0.1 metric 600
ip -n fixture-server link set lo up
ip -n fixture-server addr add 10.77.0.1/24 dev server-link
ip -n fixture-server link set server-link up
ip -n fixture-server addr add 1.2.3.4/32 dev lo
ip -n fixture-server addr add 1.2.3.53/32 dev lo
PROBE=/tmp/happ-v2-test/tests/happ_v2_runtime_probe.py
ip netns exec fixture-server python3 "$PROBE" --proxy >/tmp/fixture-proxy.log 2>&1 & proxy=$!
ip netns exec fixture-server python3 "$PROBE" --origin >/tmp/fixture-origin.log 2>&1 & origin=$!
/opt/happ/bin/happd >/tmp/fixture-daemon.log 2>&1 & daemon=$!
cleanup() {
  local rc=$?
  nft -j list table inet fixture_gate || true
  for log in /tmp/fixture-{proxy,origin,daemon}.log /home/omarchy/.local/state/vpn-manager/vpn-manager.log; do
    printf '\n--- %s ---\n' "$log"
    tail -n 35 "$log" 2>/dev/null || true
  done
  ip netns exec fixture-server ss -nt || true
  kill "$daemon" "$origin" "$proxy" 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT
for _ in $(seq 1 50); do [[ -S /tmp/happd-v2.sock ]] && break; sleep .1; done
nft -f - <<'NFT'
table inet fixture_gate {
 counter marked_proxy {}
 counter direct_bad {}
 chain output {
  type filter hook output priority 0; policy accept;
  oifname "uplink" ip daddr 1.2.3.0/24 counter name direct_bad reject
  oifname "uplink" udp dport 53 counter name direct_bad reject
  oifname "uplink" ip daddr 10.77.0.1 th dport { 32000, 32001 } meta mark 0x6b73 counter name marked_proxy accept
  oifname "uplink" ip daddr 10.77.0.1 th dport { 32000, 32001 } counter name direct_bad reject
 }
}
NFT
sleep .3
ip -n fixture-server route get 1.2.3.4
ip netns exec fixture-server ss -lntup
ip netns exec fixture-server python3 -c 'import http.client; c=http.client.HTTPConnection("1.2.3.4",8080,timeout=2); c.request("GET","/"); print("origin control",c.getresponse().read())'
setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/omarchy PYTHONPATH="$PYTHONPATH" OMARCHY_VPN_DISPOSABLE_HAPP_PROBE=1 python3 "$PROBE" --client
nft -j list table inet fixture_gate | PYTHONPATH="$PYTHONPATH:/tmp/happ-v2-test/tests" python3 -c 'import json,sys; from happ_v2_runtime_probe import verify_counters; v={x["counter"]["name"]:x["counter"]["packets"] for x in json.load(sys.stdin)["nftables"] if "counter" in x}; verify_counters(v); print(json.dumps({"packet_counters":v}))'
GUEST
