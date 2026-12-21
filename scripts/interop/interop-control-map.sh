#!/usr/bin/env bash
# Run in the standard bounded systemd scope. Requires Docker and openssl.
# Headscale v0.29.8, source 5aeae67c551d681f79e14be45eddac093c604de8.
# SWIFT_TAILSCALE_HEADSCALE_BINARY selects a native binary built from that source instead
# of the image, for hosts without a container runtime (such as macOS without Docker).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
umask 077
image='headscale/headscale@sha256:f549a444481d7ab0ad8b506a7ee43cadb00001a20fbaec34b56f8ccb136735e0'
headscale_binary="${SWIFT_TAILSCALE_HEADSCALE_BINARY:-}"
if [[ -z "$headscale_binary" ]]; then
  docker_cmd=(docker)
  if ! docker info >/dev/null 2>&1; then docker_cmd=(sudo -n docker); fi
  "${docker_cmd[@]}" info >/dev/null
fi
bin=''
if [[ -z "${SWIFT_TAILSCALE_FOUR_WAY_RUNNER:-}" && -z "${SWIFT_TAILSCALE_FIXTURE_RUNNER:-}" ]]; then
  bin="$(scripts/interop/build-interop.sh ControlMapInterop)"
fi
# SWIFT_TAILSCALE_FIXTURE_PARENT can move disposable state to a local volume when the
# repository is on a filesystem without fsync/Unix-socket support (VirtIOFS).
fixture_parent="${SWIFT_TAILSCALE_FIXTURE_PARENT:-$PWD/.build}"
mkdir -p "$fixture_parent"
work="$(mktemp -d "$fixture_parent/control-map-interop.XXXXXX")"
container_id=''
headscale_pid=''
socket_dir=''
client_pids=()
cleanup() {
  for pid in "${client_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${client_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  if [[ -n "$headscale_pid" ]]; then
    kill "$headscale_pid" 2>/dev/null || true
    wait "$headscale_pid" 2>/dev/null || true
  fi
  if [[ -n "$container_id" ]]; then
    "${docker_cmd[@]}" logs "$container_id" > "$work/headscale.log" 2>&1 || true
    "${docker_cmd[@]}" rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  # Node/key JSON and SQLite include credentials. Keep only public summaries,
  # certificates, configuration and the error-level server log for diagnosis.
  rm -f "$work/auth.key" "$work/key.json" "$work/nodes.json" "$work/server.key" "$work/ca.key"
  rm -rf "$work/state"
  if [[ -n "$socket_dir" ]]; then rm -rf "$socket_dir"; fi
}
trap cleanup EXIT
mkdir "$work/state"
port="$(python3 - <<'PY'
import os, socket
# The private router binds both the control bridge and DERP to this port space.
# The relay has not started yet, so an ordinary free-port probe can select it.
excluded = int(os.environ.get('SWIFT_TAILSCALE_CORE_API_RELAY_PORT', '0'))
while True:
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port = s.getsockname()[1]
    if port != excluded:
        print(port)
        break
PY
)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=swift-tailscale-registration-test-ca \
  -keyout "$work/ca.key" -out "$work/ca.pem" > "$work/openssl.log" 2>&1
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$work/server.key" -out "$work/server.csr" >> "$work/openssl.log" 2>&1
cat > "$work/server.ext" <<'EXT'
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EXT
if [[ "${SWIFT_TAILSCALE_FOUR_WAY_KERNEL:-}" == 1 ]]; then
  python3 - "$work/server.ext" <<'PYNATCERT'
from pathlib import Path
import sys
p = Path(sys.argv[1])
p.write_text(p.read_text().replace('IP:127.0.0.1', 'IP:127.0.0.1,IP:10.77.0.1'))
PYNATCERT
fi
openssl x509 -req -days 1 -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
  -CAcreateserial -extfile "$work/server.ext" -out "$work/server.pem" >> "$work/openssl.log" 2>&1
cat > "$work/derp.yaml" <<'DERP'
regions:
  999:
    regionid: 999
    regioncode: local
    regionname: Initial polling relay
    nodes:
      - name: 999a
        regionid: 999
        hostname: localhost
        ipv4: 127.0.0.1
        derpport: 1
DERP
if [[ -n "${SWIFT_TAILSCALE_FOUR_WAY_RUNNER:-}" || -n "${SWIFT_TAILSCALE_FIXTURE_RUNNER:-}" ]]; then
  python3 - "$work/derp.yaml" "$SWIFT_TAILSCALE_CORE_API_RELAY_PORT" <<'PYDERP'
from pathlib import Path
import sys
path = Path(sys.argv[1])
path.write_text(path.read_text().replace('derpport: 1', 'derpport: ' + str(int(sys.argv[2]))))
PYDERP
fi
if [[ "${SWIFT_TAILSCALE_FOUR_WAY_KERNEL:-}" == 1 ]]; then
  python3 - "$work/derp.yaml" <<'PYNATDERP'
from pathlib import Path
import sys
p = Path(sys.argv[1])
p.write_text(p.read_text().replace('ipv4: 127.0.0.1', 'ipv4: 10.78.0.1\n        stunport: 3478'))
PYNATDERP
fi
if [[ -n "$headscale_binary" ]]; then
  # The native server shares the host's port space, so its auxiliary listeners
  # also take free ports. Paths refer to the same files the container mounts.
  read -r metrics_port grpc_port < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(2)]
for s in sockets:
    s.bind(('127.0.0.1', 0))
print(*(s.getsockname()[1] for s in sockets))
PY
)
  config_dir="$work"
  state_dir="$work/state"
  # Some host volumes (for example VirtIOFS) cannot bind Unix sockets.
  socket_dir="$(mktemp -d /tmp/swift-tailscale-headscale.XXXXXX)"
  unix_socket="$socket_dir/headscale.sock"
  listen_addr="127.0.0.1:$port"
  metrics_addr="127.0.0.1:$metrics_port"
  grpc_addr="127.0.0.1:$grpc_port"
else
  config_dir=/etc/headscale
  state_dir=/var/lib/headscale
  unix_socket="$state_dir/headscale.sock"
  listen_addr=0.0.0.0:8443
  metrics_addr=127.0.0.1:9090
  grpc_addr=127.0.0.1:50443
fi
# A runner may replace the DNS section (for example split-DNS routes).
if [[ -n "${SWIFT_TAILSCALE_FIXTURE_DNS:-}" ]]; then
  dns_block="$(cat -- "$SWIFT_TAILSCALE_FIXTURE_DNS")"
else
  dns_block='dns:
  magic_dns: false
  base_domain: registration.test
  override_local_dns: false
  nameservers:
    global: []'
fi
cat > "$work/config.yaml" <<CONFIG
server_url: https://localhost:$port
listen_addr: $listen_addr
metrics_listen_addr: $metrics_addr
grpc_listen_addr: $grpc_addr
noise:
  private_key_path: $state_dir/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
  urls: []
  paths: [$config_dir/derp.yaml]
  auto_update_enabled: true
  update_frequency: 1s
disable_check_updates: true
ephemeral_node_inactivity_timeout: 30m
database:
  type: sqlite
  sqlite:
    path: $state_dir/db.sqlite
    write_ahead_log: true
unix_socket: $unix_socket
unix_socket_permission: "0600"
tls_cert_path: $config_dir/server.pem
tls_key_path: $config_dir/server.key
policy:
  mode: database
  path: ""
$dns_block
log:
  level: error
  format: text
CONFIG
if [[ -n "$headscale_binary" ]]; then
  "$headscale_binary" --config "$work/config.yaml" serve > "$work/headscale.log" 2>&1 &
  headscale_pid=$!
else
  container_id="$("${docker_cmd[@]}" run -d --memory=256m --memory-swap=256m --cpus=1 \
    --user "$(id -u):$(id -g)" -p "127.0.0.1:$port:8443" \
    -v "$work:/etc/headscale:ro" -v "$work/state:/var/lib/headscale:rw" \
    "$image" --config /etc/headscale/config.yaml serve)"
fi
ready=false
for _ in $(seq 1 150); do
  if curl --silent --fail --cacert "$work/ca.pem" "https://localhost:$port/key?v=130" > /dev/null; then
    ready=true
    break
  fi
  sleep .1
done
if [[ "$ready" != true ]]; then
  echo "Headscale did not start; diagnostics: $work" >&2
  exit 1
fi
headscale() {
  if [[ -n "$headscale_binary" ]]; then
    "$headscale_binary" --config "$work/config.yaml" "$@"
  else
    "${docker_cmd[@]}" exec "$container_id" /ko-app/headscale --config /etc/headscale/config.yaml "$@"
  fi
}
headscale users create swift-registration --output json > "$work/user.json"
user_id="$(python3 - "$work/user.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1]))['id'])
PY
)"
headscale preauthkeys create --user "$user_id" --reusable --output json > "$work/key.json"
python3 - "$work/key.json" "$work/auth.key" <<'PY'
import json,sys
key=json.load(open(sys.argv[1]))
assert not key.get('ephemeral',False)
open(sys.argv[2],'w').write(key['key'])
PY
if [[ -n "${SWIFT_TAILSCALE_FOUR_WAY_RUNNER:-}" ]]; then
  if [[ -n "${SWIFT_TAILSCALE_FOUR_WAY_FILTER_POLICY:-}" ]]; then
    cp -- "$SWIFT_TAILSCALE_FOUR_WAY_FILTER_POLICY" "$work/four-way-policy.json"
    headscale policy set --file "$config_dir/four-way-policy.json" > "$work/four-way-policy.log"
  fi
  if [[ "${SWIFT_TAILSCALE_FOUR_WAY_KERNEL:-}" == 1 ]]; then
    python3 scripts/four_way/kernel_nat.py "$work" "$port"
  else
    python3 "$SWIFT_TAILSCALE_FOUR_WAY_RUNNER" --fixture "$work" --control-port "$port"
  fi
  exit
fi
# Other host harnesses receive the same fixture and relay-port contract.
if [[ -n "${SWIFT_TAILSCALE_FIXTURE_RUNNER:-}" ]]; then
  if [[ -n "${SWIFT_TAILSCALE_FIXTURE_POLICY:-}" ]]; then
    cp -- "$SWIFT_TAILSCALE_FIXTURE_POLICY" "$work/fixture-policy.json"
    headscale policy set --file "$config_dir/fixture-policy.json" > "$work/fixture-policy.log"
  fi
  # The exact Headscale command, for runners that change routes or nodes.
  if [[ -n "$headscale_binary" ]]; then
    headscale_argv=("$headscale_binary" --config "$work/config.yaml")
  else
    headscale_argv=("${docker_cmd[@]}" exec "$container_id" /ko-app/headscale --config /etc/headscale/config.yaml)
  fi
  python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${headscale_argv[@]}" > "$work/headscale-argv.json"
  python3 "$SWIFT_TAILSCALE_FIXTURE_RUNNER" --fixture "$work" --control-port "$port"
  exit
fi
# Each background process is a small live client; all compilation is already complete.
# File barriers reflect actual consumed maps, not arbitrary settle sleeps.
start_client() {
  timeout 120s "$bin" "https://localhost:$port/" "$work/ca.pem" "$work/auth.key" "$1" "$work" > "$work/$1.log" 2>&1 &
  client_pids+=("$!")
}
wait_event() {
  for _ in $(seq 1 600); do
    if [[ -f "$work/$1.ready" ]]; then return; fi
    sleep .1
  done
  echo "Missing consumed map event $1; diagnostics: $work" >&2
  return 1
}
start_client peer
wait_event peer-ready
start_client observer
wait_event initial
wait_event filter-allowed
start_client newpeer
wait_event newpeer-ready
wait_event incremental
timeout 30s "$bin" "https://localhost:$port/" "$work/ca.pem" "$work/auth.key" update "$work" > "$work/update.log" 2>&1
wait_event endpoint-derp
sed -i 's/Initial polling relay/Reloaded polling relay/' "$work/derp.yaml"
wait_event derp-map
# Stop the deleted identity so its reusable key cannot register it again.
kill "${client_pids[2]}"
wait "${client_pids[2]}" 2>/dev/null || true
# Headscale can replace NodeRemove with Full when updating policy.
# Verify that deletion reaches the consumer under either valid representation;
# unit tests independently exercise explicit PeersRemoved deltas through NIO.
headscale nodes list --output json > "$work/nodes.json"
python3 - "$work/nodes.json" > "$work/remove.ids" <<'PY'
import json,sys
nodes=json.load(open(sys.argv[1]))
assert len(nodes)==3
print(next(node['id'] for node in nodes if node['name']=='map-newpeer'))
PY
while read -r node_id; do
  headscale nodes delete --identifier "$node_id" --force >> "$work/delete.log"
done < "$work/remove.ids"
wait_event removed
cat > "$work/policy.json" <<'POLICY'
{"acls":[{"action":"accept","src":["100.64.0.0/10"],"dst":["100.64.0.0/10:81"]}]}
POLICY
headscale policy set --file "$config_dir/policy.json" > "$work/policy-update.log"
wait_event filter-changed
kill "${client_pids[0]}"
wait "${client_pids[0]}" 2>/dev/null || true
# Delete the last peer, then reset only sockets to this disposable server.
# The server stays available, allowing Rust's five immediate retries to recover.
# Headscale can send empty Peers without an explicit removal; the replacement
# map after reconnect must still clear the downstream peer set.
headscale nodes list --output json > "$work/nodes.json"
python3 - "$work/nodes.json" > "$work/remove.ids" <<'PYIDS'
import json,sys
nodes=json.load(open(sys.argv[1]))
assert len(nodes)==2
print(next(node['id'] for node in nodes if node['name']=='map-peer'))
PYIDS
while read -r node_id; do
  headscale nodes delete --identifier "$node_id" --force >> "$work/delete.log"
done < "$work/remove.ids"
sudo -n ss -K state established dst 127.0.0.1 dport = ":$port" > "$work/reset.log"
wait_event reconnected-empty
headscale nodes list --output json > "$work/nodes.json"
python3 - "$work/nodes.json" <<'PYIDENTITY'
import json,sys
nodes=json.load(open(sys.argv[1]))
assert len(nodes)==1 and nodes[0]['name']=='map-observer'
PYIDENTITY
wait "${client_pids[1]}"
cat "$work/result.json"
printf '\nMap polling interop artifacts: %s\n' "$work"
