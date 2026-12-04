#!/usr/bin/env bash
# Everything to rerun after reviewing a new tailscale-rs or Go reference pin,
# in order, stopping at the first failure:
# the upstream test inventory and mapping, the Rust reference workspace, the
# reference crates' own tests, every fixture family, the Store iterator checks
# and the D7-D13 evidence probes. Run inside the repository's bounded scope;
# every build is serial. `make reference-check` runs this script.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export GOMAXPROCS=1
if [ -n "${SWIFT_TAILSCALE_JOBS:-}" ]; then export CARGO_BUILD_JOBS="$SWIFT_TAILSCALE_JOBS"; fi
go="$(python3 scripts/go_toolchain.py)"
reference=.build/rust-reference/Cargo.toml
harness=Benchmarks/RustReference/Cargo.toml

step() { printf '\n== %s\n' "$*"; }

step 'Pinned checkout, upstream test inventory and Swift mapping'
python3 scripts/rust_reference.py
python3 scripts/references/inventory-upstream.py --check
python3 scripts/references/map-upstream-tests.py --check
python3 scripts/checks/check-store-coverage.py

step 'Rust reference harness: format, build, tests, Clippy'
cargo fmt --manifest-path "$harness" --all -- --check
cargo build --offline --locked --release --all-targets --manifest-path "$harness"
cargo test --offline --locked --release --tests --manifest-path "$harness" -- --test-threads=1
cargo clippy --offline --locked --release --all-targets --manifest-path "$harness" -- -D warnings
rustfmt --check --edition 2024 Benchmarks/RustReference/standalone/{control_models_reference,control_noise_reference,store_reference}.rs

step 'Reference crates used by fixtures and standalone consumers'
cargo test --offline --locked --manifest-path "$reference" \
  -p ts_control_serde -p ts_packetfilter_serde -p ts_capabilityversion -p ts_nodecapability \
  -p ts_peercapability -p ts_control_noise -p ts_kv_store -p ts_kv_store_tokio -- --test-threads=1

step 'Go control oracles (historical and current module graphs)'
(cd Validation/Interop/GoDERP &&
  GOTOOLCHAIN=go1.25.3 GOEXPERIMENT= GOWORK=off "$go" vet ${SWIFT_TAILSCALE_JOBS:+-p "$SWIFT_TAILSCALE_JOBS"} -modfile=historical.mod ./control &&
  GOTOOLCHAIN=local GOEXPERIMENT= GOWORK=off "$go" vet ${SWIFT_TAILSCALE_JOBS:+-p "$SWIFT_TAILSCALE_JOBS"} -mod=readonly ./control ./controlnoise)

step 'Every committed fixture reproduces'
python3 scripts/references/fixtures.py check

step 'Store iterator checks and the D7-D13 evidence probes'
python3 scripts/references/build-reference.py store
.build/store-reference/reference --iterator-checks
python3 scripts/references/rust-probes.py --all

echo 'Reference check passed: inventory, harness, crate tests, fixtures, Store checks and evidence probes.'
