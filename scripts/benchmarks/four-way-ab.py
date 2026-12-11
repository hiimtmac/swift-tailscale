#!/usr/bin/env python3
"""Alternate a baseline and a candidate swift-tailscale build in the public four-way fixture.

Each round runs the baseline worktree's runner and this checkout's runner, in
alternating order (base/candidate, candidate/base, ...), so slow drift on the
host affects both builds equally. Both trees must already have built
`.build/four-way` (`python3 scripts/four_way/build.py swift-tailscale`). Prints each
sample and the median throughput and candidate CPU seconds per role. This is a
development comparison, not a headline capture: use the ordinary runner and
report generator for published results. Run inside the bounded systemd scope.
"""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True,
                        help='worktree holding the baseline source and its .build/four-way')
    parser.add_argument('--output', type=Path, required=True, help='new directory for every sample')
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--bytes', type=int, default=512 * 1024 * 1024)
    parser.add_argument('--scenario', choices=['direct', 'relay', 'nat'], default='direct')
    parser.add_argument('--connections', type=int, default=1)
    parser.add_argument('--role', action='append', choices=['send', 'receive'])
    args, extra = parser.parse_known_args()
    trees = {'base': args.baseline.resolve(), 'candidate': ROOT}
    for name, tree in trees.items():
        if not (tree / '.build/four-way/swift-tailscale').is_file():
            parser.error(f'{name} tree has no .build/four-way/swift-tailscale; build it first')
    output = args.output.resolve()
    output.mkdir(parents=True)  # Never mix samples with an earlier comparison.
    roles = args.role or ['send', 'receive']
    results = {name: {role: [] for role in roles} for name in trees}
    for round_index in range(args.rounds):
        order = ['base', 'candidate'] if round_index % 2 == 0 else ['candidate', 'base']
        for name in order:
            sample = output / f'{name}-{round_index}'
            command = [sys.executable, 'scripts/benchmarks/benchmark-four-way.py', '--skip-build', '--candidate', 'swift-tailscale',
                       '--scenario', args.scenario, '--connections', str(args.connections),
                       '--samples', '1', '--bytes', str(args.bytes), '--output', str(sample), *extra]
            for role in args.role or []:
                command += ['--role', role]
            run = subprocess.run(command, cwd=trees[name], capture_output=True, text=True)
            for role in roles:
                path = sample / f'{args.scenario}-{role}-c{args.connections}-0-swift-tailscale' / 'result.json'
                result = json.loads(path.read_text()) if path.exists() else {}
                passed = result.get('status') == 'passed'
                results[name][role].append([result['throughput_mib_s'], result['cpu_seconds']] if passed else None)
            print(name, round_index, {role: results[name][role][-1] for role in roles}, flush=True)
            if run.returncode:
                print(run.stdout[-2000:], run.stderr[-2000:], file=sys.stderr)
    (output / 'summary.json').write_text(json.dumps(results, indent=1) + '\n')
    for role in roles:
        base = [sample for sample in results['base'][role] if sample]
        candidate = [sample for sample in results['candidate'][role] if sample]
        failed = sum(sample is None for name in trees for sample in results[name][role])
        if not base or not candidate:
            print(f'{role}: no comparison ({failed} failed samples)')
            continue
        throughput = [statistics.median(sample[0] for sample in group) for group in (base, candidate)]
        cpu = [statistics.median(sample[1] for sample in group) for group in (base, candidate)]
        print(f'{role}: base {throughput[0]:.2f} MiB/s ({cpu[0]:.2f} CPU s), '
              f'candidate {throughput[1]:.2f} MiB/s ({cpu[1]:.2f} CPU s): '
              f'{100 * (throughput[1] / throughput[0] - 1):+.2f}% throughput, '
              f'{100 * (cpu[1] / cpu[0] - 1):+.2f}% CPU; {failed} failed samples')


if __name__ == '__main__':
    main()
