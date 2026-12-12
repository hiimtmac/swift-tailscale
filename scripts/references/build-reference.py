#!/usr/bin/env python3
"""Build a standalone consumer of the pinned Rust reference, without changing manifests or pins.

Each target compiles one reference package offline with its locked graph, then
links the target's standalone sources (by default in
Benchmarks/RustReference/standalone) against those rlibs and lints them with
Clippy. `--historical` uses the
original b44db0d revision for targets whose committed fixtures came from it.
Run in the bounded serial scope; nothing here is linked into Swift targets.
"""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402
from go_toolchain import go_tool  # noqa: E402
from rust_reference import RELEASE_ENVIRONMENT, ROOT, build_standalone, crate_artifacts, prepare_reference  # noqa: E402

HISTORICAL = 'b44db0da2dc2cc4becd58d1337e81267cf426e17'


@dataclass(frozen=True)
class Target:
    package: str
    crates: tuple
    # Standalone source stem (or repository-relative .rs path) -> executable path under .build.
    outputs: dict
    features: str | None = None
    # Keep Cargo's JSON log and the features/revision/compiler beside the executable.
    record: bool = False
    historical: bool = False
    clippy: bool = True
    flags: tuple = ('-C', 'opt-level=3')
    environment: tuple = tuple(RELEASE_ENVIRONMENT.items())


TARGETS = {
    'control': Target('ts_control_serde', ('ts_control_serde', 'serde_json'),
                      {'control_models_reference': 'control-bench/rust-reference'}, clippy=False),
    'control-noise': Target('ts_control_noise', ('ts_control_noise', 'bytes', 'tokio_util', 'chacha20poly1305'),
                            {'control_noise_reference': 'control-noise-reference/reference'}, clippy=False),
    'core-api': Target('ts_packet', ('ts_packet',), {'core_api_buffers': 'packet-buffer-reference/core-api'}),
    'dataplane': Target('ts_dataplane', ('ts_dataplane', 'ts_bart', 'ts_packet', 'ts_transport', 'ts_tunnel',
                                         'ts_packetfilter', 'etherparse'),
                        {'dataplane_reference': 'dataplane-reference/reference'}, historical=True),
    'disco': Target('ts_disco_protocol', ('ts_disco_protocol', 'ts_keys', 'zerocopy'),
                    {'disco_reference': 'disco-reference/reference', 'disco_benchmark': 'disco-reference/benchmark'},
                    historical=True),
    'disco-crypto': Target('ts_disco_protocol', ('ts_disco_protocol', 'ts_keys', 'zerocopy', 'crypto_box'),
                           {'disco_crypto_reference': 'disco-reference/crypto-reference',
                            'disco_crypto_benchmark': 'disco-reference/crypto-benchmark'}, historical=True),
    'packet-buffer': Target('ts_packet', ('ts_packet',),
                            {'packet_buffer_reference': 'packet-buffer-reference/reference'}),
    # PeerDb transcripts and workloads of the historical revision, which wrote the fixtures.
    'peer': Target('ts_runtime', ('ts_runtime', 'ts_control', 'ts_keys', 'ts_transport'),
                   {'peer_reference': 'peer-reference/reference'}, historical=True),
    # The matched peer workloads at the current pin, over ts_runtime's key-value Peers schema.
    'peer-benchmark': Target('ts_runtime', ('ts_kv_store', 'ts_control', 'ts_keys', 'ts_transport', 'ts_bart',
                                            'ipnet', 'smallvec'),
                             {'peer_benchmark': 'peer-reference/benchmark'}),
    'routing': Target('ts_dataplane', ('ts_dataplane', 'ts_bart', 'ts_packet', 'ts_transport'),
                      {'routing_reference': 'routing-reference/reference'}, historical=True),
    'store': Target('ts_kv_store', ('ts_kv_store',), {'store_reference': 'store-reference/reference'}),
    # The Go STUN reference is built alongside; see build_go_stun.
    'stun': Target('ts_netcheck', ('ts_netcheck', 'stun_rs', 'bytes'),
                   {'stun_reference': 'stun-reference/reference', 'stun_benchmark': 'stun-reference/benchmark'},
                   historical=True),
    # Only the runtime's Tokio pin: a socket loop without reference crates.
    # The 11.8 TCP application adapter, built with the reference's native std/Tokio features.
    'tcp-applications': Target('ts_netstack_smoltcp', ('ts_netstack_smoltcp', 'tokio'),
                               {'Validation/Interop/RustTCPApplications/main.rs': 'netstack-11-8/rust/reference'},
                               features='std,tokio,smoltcp/std,tokio/net,tokio/rt,tokio/macros,tokio/io-util',
                               record=True, clippy=False),
    'udp-socket': Target('ts_runtime', ('tokio',), {'udp_socket_reference': 'udp-recovery/rust-udp-socket'},
                         clippy=False, flags=('-C', 'opt-level=3', '-C', 'lto=thin'),
                         environment=(('CARGO_BUILD_JOBS', '1'),)),
}


def build_go_stun(historical):
    subprocess.run(
        [go_tool(), 'build', *build_jobs.go_flag(), '-mod=readonly', *(['-modfile=historical.mod'] if historical else []),
         '-o', str(ROOT / '.build/stun-reference/go-reference'), './stun'],
        cwd=ROOT / 'Validation/Interop/GoDERP', check=True,
        env=dict(os.environ, GOMAXPROCS='1', GOTOOLCHAIN='go1.25.3' if historical else 'local',
                 GOEXPERIMENT='', GOWORK='off'))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('target', choices=sorted(TARGETS))
    parser.add_argument('--historical', action='store_true', help=f'Use the original {HISTORICAL[:7]} revision')
    args = parser.parse_args()
    target = TARGETS[args.target]
    if args.historical and not target.historical:
        parser.error(f'{args.target} has no historical fixtures')
    revision = HISTORICAL if args.historical else None
    checkout = prepare_reference(revision)
    record = (ROOT / '.build' / next(iter(target.outputs.values()))).parent if target.record else None
    if record:
        record.mkdir(parents=True, exist_ok=True)
    artifacts = crate_artifacts(checkout, target.package, features=target.features,
                                environment=dict(target.environment), log=record and record / 'artifacts.jsonl')
    for source, output in target.outputs.items():
        path = source if source.endswith('.rs') else f'Benchmarks/RustReference/standalone/{source}.rs'
        build_standalone(checkout, artifacts, path, ROOT / '.build' / output, target.crates,
                         flags=target.flags, clippy=target.clippy)
    if record:
        (record / 'configuration.json').write_text(json.dumps({
            'features': target.features,
            'revision': subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip(),
            'compiler': subprocess.check_output(['rustc', '--version'], text=True).strip()}, indent=2) + '\n')
    if args.target == 'stun':
        build_go_stun(args.historical)
    # The build must leave the pinned checkout unchanged.
    prepare_reference(revision)


if __name__ == '__main__':
    main()
