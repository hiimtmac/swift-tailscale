#!/usr/bin/env bash
# Internal helper: invoked only in a disposable, anonymous network namespace.
# Fixed keys are public test fixtures, never production identities.
set -euo pipefail
bin="${1:?interop executable}"
wg_tool="${2:?stock wg executable}"
tmp="$(mktemp -d /tmp/swift-tailscale-wg-XXXXXX)"
probe_pid=""
cleanup() {
  result=$?
  if [[ "$result" != 0 && -f "$tmp/responder.log" ]]; then
    cat "$tmp/responder.log"
    "$wg_tool" show wg-test latest-handshakes || true
    "$wg_tool" show wg-test transfer || true
    ip -s link show wg-test || true
  fi
  if [[ -n "$probe_pid" ]]; then kill "$probe_pid" 2>/dev/null || true; wait "$probe_pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
  return "$result"
}
trap cleanup EXIT
umask 077
python3 - "$tmp" <<'PY'
import base64, pathlib, sys
root = pathlib.Path(sys.argv[1])
for name, byte in [('swift', 1), ('kernel', 2), ('psk', 3)]:
    (root / name).write_bytes(base64.b64encode(bytes([byte]) * 32) + b'\n')
PY
peer="$("$wg_tool" pubkey < "$tmp/swift")"
ip link set lo up
configure() {
  ip link add wg-test type wireguard
  "$wg_tool" set wg-test private-key "$tmp/kernel" listen-port 51820 \
    peer "$peer" preshared-key "$tmp/psk" allowed-ips 192.0.2.1/32 endpoint 127.0.0.1:51821
  ip address add 192.0.2.2/24 dev wg-test
  ip link set wg-test up
}
check_handshake() {
  "$wg_tool" show wg-test latest-handshakes | awk '$2 > 0 {ok=1} END {exit !ok}'
  "$wg_tool" show wg-test transfer | awk '$2 > 0 && $3 > 0 {ok=1} END {exit !ok}'
}
configure
"$bin"
check_handshake
ip link delete wg-test
configure
"$bin" --responder > "$tmp/responder.log" 2>&1 &
probe_pid=$!
# Wait for the bound socket so this tests the handshake, not process startup loss.
ready=false
for attempt in {1..200}; do
  if [[ -n "$(ss -H -lun 'sport = :51821')" ]]; then ready=true; break; fi
  kill -0 "$probe_pid"
  sleep 0.01
done
[[ "$ready" == true ]]
ping -n -I wg-test -c 1 -w 15 192.0.2.1
wait "$probe_pid"
probe_pid=""
cat "$tmp/responder.log"
check_handshake
echo 'PASS: both roles, nonzero kernel handshake timestamps, bidirectional transfer counters'
