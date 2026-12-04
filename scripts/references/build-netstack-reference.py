#!/usr/bin/env python3
"""Build the exact reviewed netstack reference without changing its checkout."""
import sys
import argparse
import json
import hashlib
import tomllib
import os
from pathlib import Path
import subprocess

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402

from rust_reference import prepare_reference

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-std', action='store_true',
                        help='Enable smoltcp CUBIC with smoltcp/std, which its no_std compile defect requires')
    parser.add_argument('--preaccept-eof', action='store_true',
                        help='Run the pinned listener early-EOF regression and accepted-stream control')
    parser.add_argument('--last-ack-window', action='store_true',
                        help='Replay the pinned LAST_ACK zero-window reopening defect')
    args = parser.parse_args()
    if (args.preaccept_eof or args.last_ack_window) and not args.native_std:
        parser.error('TCP regression probes require the existing --native-std workaround')
    reference = prepare_reference()
    output = ROOT / ('.build/netstack-reference-native-std' if args.native_std else '.build/netstack-reference')
    output.mkdir(exist_ok=True)
    env = dict(os.environ, **build_jobs.cargo_environment(), CARGO_PROFILE_RELEASE_OPT_LEVEL='3',
               CARGO_PROFILE_RELEASE_LTO='false')
    result = subprocess.run([
        'cargo', 'build', *build_jobs.cargo_flag(), '--offline', '--locked', '--release',
        '--manifest-path', str(reference / 'Cargo.toml'), '-p', 'ts_netstack_smoltcp',
        # tailscale-rs a2a56c4 dropped socket-tcp-cubic only to publish (CUBIC needs std);
        # Swift keeps CUBIC (N7), so its reference transcripts select it explicitly.
        *(['--features', 'smoltcp/std,smoltcp/socket-tcp-cubic'] if args.native_std else []),
        '--message-format=json'], env=env, text=True, stdout=subprocess.PIPE)
    (output / 'artifacts.jsonl').write_text(result.stdout)
    result.check_returncode()
    artifacts = {}
    for line in result.stdout.splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact':
            for filename in item['filenames']:
                if filename.endswith('.rlib'):
                    artifacts[item['target']['name']] = filename
    command = ['rustc', '--edition=2024', '-C', 'opt-level=3', '-F', 'unsafe-code',
               '-L', f'dependency={reference}/target/release/deps',
               str(ROOT / 'Benchmarks/RustReference/standalone/netstack_reference.rs'),
               '-o', str(output / 'reference')]
    for crate in ('ts_netstack_smoltcp', 'bytes'):
        command += ['--extern', f'{crate}={artifacts[crate]}']
    subprocess.run(command, check=True, env=env)
    if args.native_std:
        command[command.index(str(ROOT / 'Benchmarks/RustReference/standalone/netstack_reference.rs'))] = str(ROOT / 'Benchmarks/RustReference/standalone/netstack_benchmark.rs')
        command[command.index('-o') + 1] = str(output / 'benchmark')
        subprocess.run(command, check=True, env=env)
        command[command.index(str(ROOT / 'Benchmarks/RustReference/standalone/netstack_benchmark.rs'))] = str(ROOT / 'Benchmarks/RustReference/standalone/udp_reference.rs')
        command[command.index('-o') + 1] = str(output / 'udp-reference')
        subprocess.run(command, check=True, env=env)
        command[command.index(str(ROOT / 'Benchmarks/RustReference/standalone/udp_reference.rs'))] = str(ROOT / 'Benchmarks/RustReference/standalone/tcp_reference.rs')
        command[command.index('-o') + 1] = str(output / 'tcp-reference')
        subprocess.run(command, check=True, env=env)
        if args.last_ack_window:
            fixture_path = ROOT / 'Validation/References/Netstack/tcp-last-ack-rust.json'
            fixture = json.loads(fixture_path.read_text())
            selected = json.loads((ROOT / 'Benchmarks/RustReference/upstream.json').read_text())
            if selected['revision'] != fixture['reference']['tailscale_rs_revision']:
                replay = json.loads((ROOT / 'Validation/References/Netstack/tcp-last-ack-replay.json').read_text())
                driver = ROOT / fixture['reference']['driver']
                packages = tomllib.loads((reference / 'Cargo.lock').read_text())['package']
                smoltcp = next(p for p in packages if p['name'] == 'smoltcp')
                if (selected['revision'] != replay['revision']
                        or hashlib.sha256(fixture_path.read_bytes()).hexdigest() != replay['fixture_sha256']
                        or hashlib.sha256(driver.read_bytes()).hexdigest() != replay['driver_sha256']
                        or replay['driver_sha256'] != fixture['reference']['driver_sha256']
                        or any(smoltcp[key] != value for key, value in replay['smoltcp'].items())):
                    raise RuntimeError('Review the LAST_ACK fixture, driver and smoltcp graph before replay')
            result = subprocess.run([str(output / 'tcp-reference')], input=fixture['input'] + '\n',
                                    text=True, stdout=subprocess.PIPE, check=True, timeout=30)
            (output / 'last-ack-window.log').write_text(result.stdout)
            if result.stdout.strip() != fixture['output']:
                raise RuntimeError('Pinned LAST_ACK transcript changed; inspect last-ack-window.log')
            print('Historical LAST_ACK window-reopening stall reproduced at the selected pin (exact transcript matches)')
        if args.preaccept_eof:
            command[command.index(str(ROOT / 'Benchmarks/RustReference/standalone/tcp_reference.rs'))] = str(ROOT / 'scripts/runtime/TCPPreacceptEOFProbe.rs')
            command[command.index('-o') + 1] = str(output / 'preaccept-eof')
            subprocess.run(command, check=True, env=env)
            result = subprocess.run([str(output / 'preaccept-eof')], check=True, timeout=30,
                                    text=True, stdout=subprocess.PIPE)
            (output / 'preaccept-eof.log').write_text(result.stdout)
            print(result.stdout, end='')
    prepare_reference()


if __name__ == '__main__':
    main()
