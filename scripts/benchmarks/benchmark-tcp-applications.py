#!/usr/bin/env python3
"""One prespecified matched capture per TCP link condition, with saved artifacts.

Invoke serially inside the repository's bounded validation scope. The supplied
executables are the Swift and pinned-Rust application forwarders.
This measures the whole application path, including its Python packet bridge.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--swift', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--local-transfer-bytes', type=int, choices=(134217728, 268435456),
                        default=134217728, help='Use 256 MiB to reduce local reporting-boundary effects')
    parser.add_argument('--iperf', type=Path, default=ROOT / '.build/netstack-11-8/tools/root/usr/bin/iperf3')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    plan = [
        ('local', ['--transfer-bytes', str(args.local_transfer_bytes)]),
        ('rtt20', ['--transfer-bytes', '8388608', '--delay-ms', '10', '--trace']),
        ('congested', ['--transfer-bytes', '2097152', '--delay-ms', '10', '--rate-mbps', '5', '--queue-packets', '16', '--drop-every', '97', '--trace']),
    ]
    (args.output / 'plan.json').write_text(json.dumps({'conditions': plan,
        'order': ['swift', 'rust'], 'repetitions': 1}, indent=2) + '\n')
    results = []
    for condition, options in plan:
        for label in ('swift', 'rust'):
            output = args.output / f'{condition}-{label}'
            command = [sys.executable, str(ROOT / 'scripts/interop/interop-netstack-device.py'), '--applications',
                '--binary', str(getattr(args, label).resolve()), '--output', str(output.resolve()),
                '--label', label, '--iperf', str(args.iperf.resolve()), *options]
            print(condition, label, 'started', flush=True)
            with (args.output / f'{condition}-{label}.log').open('w') as log:
                run = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
            results.append({'condition': condition, 'label': label, 'command': command, 'exit': run.returncode})
            (args.output / 'status.json').write_text(json.dumps(results, indent=2) + '\n')
            if run.returncode:
                raise SystemExit(run.returncode)
            report = json.loads((output / 'application-results.json').read_text())
            assert report['complete']
            if condition == 'congested':
                assert report['link']['counts']['periodic_drops'] > 0
                assert report['link']['counts']['queue_drops'] > 0
                assert report['link']['counts']['max_depth'] == 16
            print(condition, label, 'passed', flush=True)


if __name__ == '__main__':
    main()
