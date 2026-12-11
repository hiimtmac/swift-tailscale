#!/usr/bin/env python3
"""Run evidence probes against the exact reviewed tailscale-rs tree.

    rust-probes.py --all | NAME ...

Each probe links a harness from scripts/runtime/ against the pinned ts_runtime
build. A `module` probe appends its harness verbatim to one ts_runtime module,
so it can inspect private state without changing a production method; the
reference checkout itself stays unchanged and is verified clean afterwards.
Results go to .build/PROBE-OUTPUT/. Run inside the repository's bounded scope.
No Swift target builds or links these development-only executables.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402
from rust_reference import prepare_reference  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ENVIRONMENT = dict(os.environ, **build_jobs.cargo_environment(), CARGO_PROFILE_RELEASE_OPT_LEVEL='3',
                   CARGO_PROFILE_RELEASE_LTO='false')


@dataclass(frozen=True)
class Probe:
    summary: str
    harness: str
    output: str
    # Standalone probes link these crates; module probes append to `module` and call `entry`.
    externs: tuple = ()
    module: str | None = None
    entry: str | None = None


PROBES = {
    'derp-lifecycle': Probe('DERP restart exhaustion and removed regions (D7, D8)', 'DERPLifecycleProbe.rs',
                            'multiderp-reference', externs=('ts_runtime', 'kameo', 'tokio', 'futures')),
    'disco-relay-ping': Probe('Ping handling over DERP (D10)', 'DiscoRelayPingProbe.rs',
                              'disco-relay-ping-reference', module='disco', entry='task_10_3_reference_probe'),
    'path-discovery': Probe('Path discovery, heartbeats and trust (D9, D12, D13)', 'PathDiscoveryProbe.rs',
                            'path-discovery-reference', module='path_discoverer', entry='task_10_11_reference_probe'),
}


def runtime_artifacts(reference, out):
    """Build the pinned ts_runtime and return its dependency artifacts by crate name."""
    build = subprocess.run(['cargo', 'build', *build_jobs.cargo_flag(), '--locked', '--offline', '--release',
                            '--manifest-path', str(reference / 'Cargo.toml'), '-p', 'ts_runtime',
                            '--message-format=json'], check=True, env=ENVIRONMENT, stdout=subprocess.PIPE, text=True)
    (out / 'artifacts.jsonl').write_text(build.stdout)
    artifacts = {}
    for item in map(json.loads, build.stdout.splitlines()):
        if item.get('reason') == 'compiler-artifact':
            for filename in item['filenames']:
                if filename.endswith(('.rlib', '.so')):
                    artifacts[item['target']['name']] = filename
    return artifacts


def module_main(reference, out, probe):
    """ts_runtime's lib.rs as a binary whose `probe.module` carries the appended harness."""
    source = reference / 'crates/ts_runtime/src'
    original = (source / f'{probe.module}.rs').read_bytes()
    harness = (ROOT / 'scripts/runtime' / probe.harness).read_bytes()
    (out / f'{probe.module}.rs').write_bytes(original + b'\n' + harness)
    # Redirect the original crate's sibling modules to the unchanged checkout.
    library = (source / 'lib.rs').read_text()
    library = library.replace('include_str!("../README.md")',
                              f'include_str!({json.dumps(str(source.parent / "README.md"))})')

    def module(match):
        name = match[2]
        path = out / f'{name}.rs' if name == probe.module else source / f'{name}.rs'
        if not path.exists():
            path = source / name / 'mod.rs'
        assert path.exists(), path
        safety = '#[forbid(unsafe_code)]\n' if name == probe.module else ''
        return f'{safety}#[path = {json.dumps(str(path))}]\n{match[1] or ""}mod {name};'

    library = re.sub(r'^(pub )?mod (\w+);$', module, library, flags=re.MULTILINE)
    library += f'\n#[tokio::main(flavor = "current_thread")]\nasync fn main() {{\n    {probe.module}::{probe.entry}().await;\n}}\n'
    (out / 'main.rs').write_text(library)
    return original, harness


def run(name):
    probe = PROBES[name]
    reference = prepare_reference()
    out = ROOT / '.build' / probe.output
    out.mkdir(exist_ok=True)
    artifacts = runtime_artifacts(reference, out)
    command = ['rustc', '--edition=2024', '-C', 'opt-level=3']
    if probe.module:
        original, harness = module_main(reference, out, probe)
        command += ['-L', f'dependency={reference}/target/release/deps', str(out / 'main.rs'), '-o', str(out / 'probe')]
        command += [flag for crate, filename in sorted(artifacts.items()) if crate != 'ts_runtime'
                    for flag in ('--extern', f'{crate}={filename}')]
    else:
        command += ['-F', 'unsafe-code', '-L', f'dependency={reference}/target/release/deps',
                    str(ROOT / 'scripts/runtime' / probe.harness), '-o', str(out / 'probe')]
        command += [flag for crate in probe.externs for flag in ('--extern', f'{crate}={artifacts[crate]}')]
    subprocess.run(command, check=True, env=ENVIRONMENT)
    result = subprocess.run([str(out / 'probe')], check=True, timeout=30, stdout=subprocess.PIPE, text=True)
    (out / 'result.txt').write_text(result.stdout)
    print(result.stdout, end='', flush=True)
    if probe.module:
        (out / 'provenance.json').write_text(json.dumps({
            'revision': json.loads((ROOT / 'Benchmarks/RustReference/upstream.json').read_text())['revision'],
            f'{probe.module}_sha256': hashlib.sha256(original).hexdigest(),
            'harness_sha256': hashlib.sha256(harness).hexdigest(),
            'executable_sha256': hashlib.sha256((out / 'probe').read_bytes()).hexdigest(),
        }, indent=2) + '\n')
    prepare_reference()  # Verify that the reference checkout is still clean.


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('probes', nargs='*', metavar='NAME', help=', '.join(sorted(PROBES)))
    parser.add_argument('--all', action='store_true')
    parser.add_argument('--list', action='store_true')
    args = parser.parse_args()
    if args.list:
        for name, probe in sorted(PROBES.items()):
            print(f'{name:18} {probe.summary}')
        return 0
    selected = sorted(PROBES) if args.all else args.probes
    if not selected or set(selected) - set(PROBES):
        parser.error(f'choose --all or probes from: {", ".join(sorted(PROBES))}')
    for name in selected:
        print(f'== {name}', flush=True)
        run(name)
    return 0


if __name__ == '__main__':
    sys.exit(main())
