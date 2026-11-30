#!/usr/bin/env bash
# vm-boot creates/deletes an overlay; no shared host sockets/state/home mounts.
set -euo pipefail
: "${VM_BOOT:?set VM_BOOT to the sealed-image vm-boot executable}"
: "${VM_IMAGE:?set VM_IMAGE to a sealed disposable Omarchy qcow2}"
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
package=$(mktemp -d)
trap 'rm -rf "$package"' EXIT
tar -C /opt/happ -czf "$package/runtime.tgz" bin/happd bin/core/xray bin/core/geoip.dat bin/core/geosite.dat lib
tar -C "$ROOT" --exclude=__pycache__ --exclude='*.pyc' -czf "$package/source.tgz" \
  src tests/happ_v2_runtime_probe.py tests/happ_v2_runtime_guest.sh
tar -C "$package" -czf - runtime.tgz source.tgz | "$VM_BOOT" "$VM_IMAGE" \
  'mkdir -p /tmp/happ-v2-test && tar -xzf - -C /tmp/happ-v2-test && tar -xzf /tmp/happ-v2-test/source.tgz -C /tmp/happ-v2-test && printf "omarchy\n" | sudo -S env OMARCHY_VPN_DISPOSABLE_HAPP_PROBE=1 bash /tmp/happ-v2-test/tests/happ_v2_runtime_guest.sh'
