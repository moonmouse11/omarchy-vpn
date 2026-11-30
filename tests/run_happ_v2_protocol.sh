#!/usr/bin/env bash
# Explicitly disposable: no host sockets, state, network or VPN capabilities.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
exec docker run --rm --user 0:0 --network none --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=32m \
  --tmpfs /var/lib/happd:rw,nosuid,nodev,size=8m \
  --tmpfs /home/tester:rw,nosuid,nodev,size=8m \
  --cap-drop ALL --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges \
  -e OMARCHY_VPN_DISPOSABLE_HAPP_PROBE=1 \
  -v /opt/happ:/opt/happ:ro \
  -v /usr/lib/libcom_err.so.2:/usr/lib/x86_64-linux-gnu/libcom_err.so.2:ro \
  -v /usr/lib/libkeyutils.so.1:/usr/lib/x86_64-linux-gnu/libkeyutils.so.1:ro \
  -v "$ROOT/tests/happ_v2_protocol_probe.py:/probe.py:ro" \
  --entrypoint python3 omarchy-vpn-test /probe.py
