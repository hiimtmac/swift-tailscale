#!/usr/bin/env python3
"""Run a matched Swift/Rust component benchmark suite, or check a saved guard.

    bench.py list
    bench.py run SUITE CANDIDATE [--all] [--guard BASELINE ...] [--dry-run]
    bench.py guard BASELINE CANDIDATE [--filter REGEX]

`run` builds everything first (the Rust reference, then the Swift benchmark
tools), then times the suite's Swift workloads into the new capture CANDIDATE,
runs the Rust reference, checks the capture and finally compares it with every
guard baseline (the suite's own plus each --guard), reporting all of them
before failing. `--all` times every Swift workload where a suite allows it.
`--dry-run` prints the commands instead. Suites are defined in suites.py.

Captures live in .benchmarkBaselines/TailscaleBenchmarks, which is local to
the machine that recorded them: a guard whose baseline is absent is reported as
unavailable and fails the run; it is never a pass. Run inside the repository's
bounded systemd scope; every build and measurement is serial.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks  # noqa: E402
from checks import CAPTURES, ROOT  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402

RUST = ROOT / 'Benchmarks/RustReference/Cargo.toml'
TOOLS = ('Benchmarks', 'BenchmarkTool', 'MallocInterposerSwift')
# BenchmarkTool exit codes: 4 = improvement (accepted), 2 = regression, 5 = missing baseline.
IMPROVED, MISSING = 4, 5


class Tee:
    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for stream in self.streams:
            stream.write(text)

    def flush(self):
        for stream in self.streams:
            stream.flush()


class Run:
    """One suite run. Build methods must precede the first capture."""

    def __init__(self, candidate, *, all_workloads=False, guards=(), dry_run=False):
        self.candidate = candidate
        self.all = all_workloads
        self.extra_guards = list(guards)
        self.dry_run = dry_run
        self.results = CAPTURES / candidate
        self.bin = None
        self.written = set()

    # Processes ---------------------------------------------------------------

    def call(self, command, *, env=None, output=None, append=False, capture=False):
        command = [str(part) for part in command]
        print('+ ' + shlex.join(command), flush=True)
        if self.dry_run:
            return '' if capture else None
        environment = dict(os.environ, **(env or {}))
        if capture:
            return subprocess.run(command, cwd=ROOT, env=environment, check=True,
                                  stdout=subprocess.PIPE, text=True).stdout
        if output is None:
            subprocess.run(command, cwd=ROOT, env=environment, check=True)
            return None
        with self.open(output, append) as file:
            process = subprocess.Popen(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE, text=True)
            for line in process.stdout:
                sys.stdout.write(line)
                file.write(line)
            if process.wait():
                raise subprocess.CalledProcessError(process.returncode, command)
        return None

    def open(self, name, append=False):
        if self.dry_run:
            return contextlib.nullcontext(open(os.devnull, 'w'))
        mode = 'a' if append or name in self.written else 'w'
        self.written.add(name)
        return open(self.results / name, mode)

    def building(self):
        if self.bin is not None:
            raise RuntimeError('builds must finish before timing starts')

    # Builds ------------------------------------------------------------------

    def build(self, command):
        """Any other build step (for example rustc)."""
        self.building()
        self.call(command)

    def step(self, function, description):
        """A build step implemented in Python (for example generating benchmark inputs)."""
        self.building()
        print(f'+ {description}', flush=True)
        if not self.dry_run:
            function()

    def script(self, path, *arguments):
        self.building()
        self.call([sys.executable, f'scripts/{path}', *arguments])

    def cargo(self, *arguments, output=None):
        """A locked, offline, serial cargo command on the Rust reference workspace."""
        self.call(['cargo', arguments[0], *build_jobs.cargo_flag(), '--offline', '--locked', '--manifest-path', RUST,
                   *arguments[1:]], output=output)

    def cargo_build(self, *arguments):
        self.building()
        self.cargo(*arguments)

    def cargo_executable(self, command, kind, name):
        """Build one example/bench target (`command` is build or bench) and return its executable."""
        self.building()
        extra = ['--release'] if command == 'build' else ['--no-run']
        text = self.call(['cargo', command, *build_jobs.cargo_flag(), '--offline', '--locked', '--manifest-path', RUST,
                          *extra, f'--{kind}', name, '--message-format=json'], capture=True)
        if self.dry_run:
            return Path(f'<{name} executable>')
        paths = {item['executable'] for item in map(json.loads, text.splitlines())
                 if item.get('reason') == 'compiler-artifact' and item.get('executable')
                 and item['target']['name'] == name}
        if len(paths) != 1:
            raise RuntimeError(f'missing or ambiguous Rust executable: {name}')
        return Path(paths.pop())

    def reference(self, target):
        """Build a standalone reference (references/build-reference.py) and return its executables by stem."""
        self.script('references/build-reference.py', target)
        targets = runpy.run_path(str(ROOT / 'scripts/references/build-reference.py'))['TARGETS']
        return {stem: ROOT / '.build' / output for stem, output in targets[target].outputs.items()}

    # Timing --------------------------------------------------------------------

    def capture(self, filter, *, name=None):
        """Time the Swift workloads matching `filter` (or all with --all) into a capture."""
        if self.bin is None:
            for product in TOOLS:
                self.call([sys.executable, 'scripts/benchmark-swift.py', 'build', *build_jobs.swift_flag(), '-c', 'release',
                           '--product', product])
            self.bin = Path(self.call([sys.executable, 'scripts/benchmark-swift.py', 'build', *build_jobs.swift_flag(), '-c',
                                       'release', '--show-bin-path'], capture=True).strip() or '<bin>')
        loader = ('DYLD_INSERT_LIBRARIES', 'libMallocInterposerSwift.dylib') if sys.platform == 'darwin' \
            else ('LD_PRELOAD', 'libMallocInterposerSwift.so')
        self.call([self.bin / 'BenchmarkTool', '--command', 'baseline', '--baseline-operation', 'update',
                   '--baseline-storage-path', ROOT, '--targets', 'TailscaleBenchmarks',
                   '--benchmark-executable-paths', self.bin / 'TailscaleBenchmarks',
                   '--baseline', name or self.candidate, '--filter', '.*' if self.all and name is None else filter,
                   '--format', 'text', '--grouping', 'benchmark', '--no-progress'],
                  env={loader[0]: str(self.bin / loader[1])})

    def show(self):
        self.call([self.bin / 'BenchmarkTool', '--command', 'baseline', '--baseline-operation', 'read',
                   '--baseline-storage-path', ROOT, '--targets', 'TailscaleBenchmarks', '--baseline',
                   self.candidate, '--format', 'markdown', '--grouping', 'benchmark', '--no-progress'])

    def keep(self, **files):
        """Copy the Swift benchmark and the given files into the capture and record their hashes."""
        files = {'swift-benchmark': self.bin / 'TailscaleBenchmarks', **files}
        for name, path in files.items():
            print(f'+ cp {path} {self.results / name}', flush=True)
            if not self.dry_run:
                shutil.copy2(path, self.results / name)
        if not self.dry_run:
            checks.record_hashes(self.candidate, files)

    def keep_sources(self, *paths):
        """Copy source files into the capture's sources/ and record their hashes."""
        print(f'+ cp {" ".join(paths)} {self.results / "sources"}', flush=True)
        if self.dry_run:
            return
        directory = self.results / 'sources'
        directory.mkdir()
        for path in paths:
            shutil.copy2(ROOT / path, directory)
        (self.results / 'source-sha256.txt').write_text(''.join(
            f'{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.relative_to(ROOT)}\n'
            for file in sorted(directory.iterdir())))

    def rust(self, binary, *arguments, output='rust-results.txt'):
        """Run a Rust reference, saving its output (successive runs append)."""
        self.call([binary, *arguments], output=output)

    def cargo_bench(self, *benches, output='rust-results.txt'):
        """Run Rust Criterion-style benches built earlier with cargo_build('bench', ..., '--no-run')."""
        self.cargo('bench', *(argument for bench in benches for argument in ('--bench', bench)), output=output)

    def check(self, function, *arguments, output='allocation-checks.txt', **keywords):
        """Run a check from checks.py, saving what it prints to `output` in the capture."""
        print(f'+ check {function.__name__} -> {output}', flush=True)
        if self.dry_run:
            return
        with self.open(output) as file, contextlib.redirect_stdout(Tee(sys.stdout, file)):
            function(*arguments, **keywords)

    def guards(self, *baselines):
        """Compare the capture with each baseline (optionally (baseline, filter)); fail after all."""
        status = 0
        for item in [*baselines, *self.extra_guards]:
            baseline, filter = (item, '.*') if isinstance(item, str) else item
            result = guard(baseline, self.candidate, filter, dry_run=self.dry_run)
            status = status or result
        return status


def guard(baseline, candidate, filter='.*', *, dry_run=False):
    """BenchmarkTool's baseline check; improvements pass, regressions and missing baselines fail."""
    if not dry_run and not (CAPTURES / baseline).is_dir():
        print(f'Guard {baseline}: unavailable (no saved baseline on this machine)', file=sys.stderr, flush=True)
        return MISSING
    command = [sys.executable, 'scripts/benchmark-swift.py', 'run', *build_jobs.swift_flag(), '-c', 'release', 'BenchmarkTool',
               '--command', 'baseline', '--baseline-operation', 'check', '--baseline-storage-path', str(ROOT),
               '--targets', 'TailscaleBenchmarks', '--filter', filter, '--baseline', baseline, '--baseline',
               candidate, '--format', 'markdown', '--grouping', 'benchmark', '--no-progress']
    print('+ ' + shlex.join(command), flush=True)
    if dry_run:
        return 0
    process = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    sys.stdout.write(process.stdout)
    if (CAPTURES / candidate).is_dir():
        (CAPTURES / candidate / f'guard-{baseline}.txt').write_text(process.stdout)
    status = 0 if process.returncode == IMPROVED else process.returncode
    print(f'Guard {baseline}: {"passed" if status == 0 else f"failed (exit {status})"}',
          file=sys.stdout if status == 0 else sys.stderr, flush=True)
    return status


def main():
    import suites
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('list', help='List the suites')
    run = commands.add_parser('run', help='Run a suite into a new capture')
    run.add_argument('suite', choices=sorted(suites.SUITES))
    run.add_argument('candidate', help='New capture name (letters, digits, _ and -)')
    run.add_argument('--all', action='store_true', help='Time every Swift workload (suites marked "all")')
    run.add_argument('--guard', action='append', default=[], metavar='BASELINE', help='Additional guard baseline')
    run.add_argument('--dry-run', action='store_true', help='Print the commands without running them')
    check = commands.add_parser('guard', help='Compare one capture with a saved baseline')
    check.add_argument('baseline')
    check.add_argument('candidate')
    check.add_argument('--filter', default='.*')
    args = parser.parse_args()

    if args.command == 'list':
        for name, suite in sorted(suites.SUITES.items()):
            print(f'{name:22} {"[--all] " if suite.allows_all else ""}{suite.summary}')
        return 0
    if args.command == 'guard':
        return guard(args.baseline, args.candidate, args.filter)
    suite = suites.SUITES[args.suite]
    if not re.fullmatch(r'[A-Za-z0-9_-]+', args.candidate) or (CAPTURES / args.candidate).exists():
        parser.error('choose a new, unused capture name containing letters, digits, underscores or hyphens')
    if args.all and not suite.allows_all:
        parser.error(f'{args.suite} does not support --all')
    os.environ['CARGO_BUILD_JOBS'] = '1'
    runner = Run(args.candidate, all_workloads=args.all, guards=args.guard, dry_run=args.dry_run)
    for tool in ('swift', 'rustc'):
        runner.call([tool, '--version'])
    runner.call([sys.executable, 'scripts/rust_reference.py'])
    try:
        return suite.function(runner) or 0
    except (checks.CheckFailure, subprocess.CalledProcessError) as error:
        print(f'{args.suite}: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
