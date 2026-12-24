#!/usr/bin/env python3
"""Find async calls that a Swift 6.4 debug build for Linux arm64 miscompiles.

At -Onone the compiler puts the arguments of an async call in the wrong
registers when one of them is a direct 128-bit integer (docs/KNOWN-ISSUES.md,
"async wide arguments"). Whether a Swift type becomes one depends on its
lowering, so this reads the LLVM IR of every module instead of the sources.

Run it right after a debug build of the package's tests: it repeats that build's
compiler commands with -emit-ir. Exits 1 when a function or a call is affected.
    python3 scripts/checks/check-async-wide-arguments.py [--package DIRECTORY] [MODULE ...]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from validation_cache import ROOT, validation_scratch  # noqa: E402

DROPPED = {'-emit-dependencies', '-emit-module', '-incremental', '-c', '-enable-batch-mode', '-serialize-diagnostics',
           '-parseable-output', '-use-frontend-parseable-output', '-no-whole-module-optimization'}
DROPPED_WITH_VALUE = {'-emit-module-path', '-output-file-map', '-emit-objc-header-path', '-index-store-path', '-num-threads'}
# Ships only for WebAssembly, where the bug does not exist.
EXEMPT = {'TailscaleBrowserSupport'}
SIGNATURE = re.compile(r'^(?:define\b.*|.*\bcall )swifttailcc (?P<result>.*?) (?P<callee>@"[^"]+"|@[\w$.]+|%\w+)\((?P<arguments>.*)\)')


def commands(manifest, package):
    """Each module's compiler command that builds sources of `package`."""
    for line in manifest.read_text().splitlines():
        if not line.startswith('    args: [') or '"-module-name"' not in line or '"-emit-module"' not in line:
            continue
        arguments = json.loads(line[len('    args: '):])
        sources = [a for a in arguments if a.startswith('@')]
        if sources and not Path(sources[0][1:]).exists():
            continue  # Planned but never built: a dependency's unused product.
        text = Path(sources[0][1:]).read_text() if sources else '\n'.join(arguments)
        files = [f for f in text.replace("'", '').splitlines() if f.endswith('.swift')]
        if any(f.startswith(str(package) + '/') and '/.build/' not in f for f in files):
            yield arguments[arguments.index('-module-name') + 1], arguments


def ir_command(arguments, output):
    kept, skip = [], False
    for argument in arguments:
        if skip:
            skip = False
        elif argument in DROPPED_WITH_VALUE:
            skip = True
        elif argument not in DROPPED and not re.fullmatch(r'-j\d+', argument):
            kept.append(argument)
    return [*kept, '-whole-module-optimization', '-emit-ir', '-o', str(output)]


def affected(text):
    """Async functions and indirect async calls with a direct i128 argument, demangled later."""
    current = None
    for line in text.splitlines():
        if line.startswith('define '):
            name = re.search(r'@("[^"]+"|[\w$.]+)\(', line)
            current = name[1].strip('"') if name else None
        if 'swifttailcc' not in line or 'i128' not in line or 'swiftasync' not in line:
            continue
        match = SIGNATURE.search(line)
        if match and re.search(r'\bi128\b', match['arguments']):
            if line.startswith('define '):
                yield 'function', current
            else:
                yield 'call in', current


def check(module, arguments, directory):
    output = directory / f'{module}.ll'
    result = subprocess.run(ir_command(arguments, output), capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(f'{module}: cannot emit IR\n{result.stderr[-3000:]}')
    text = output.read_text()
    output.unlink()
    hits = set(affected(text))
    print(f'{module}: {text.count("swiftasync %0")} async functions, {len(hits)} affected'
          + (' (exempt)' if module in EXEMPT else ''), flush=True)
    return {(module, kind, name) for kind, name in hits if module not in EXEMPT}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--package', type=Path, default=ROOT)
    parser.add_argument('modules', nargs='*')
    args = parser.parse_args()
    package = args.package.resolve()
    manifest = Path(validation_scratch('test', 'debug', None, package.name)) / 'debug.yaml'
    selected = [(module, arguments) for module, arguments in commands(manifest, package)
                if not args.modules or module in args.modules]
    if not selected:
        raise SystemExit(f'{manifest} plans no such modules; build the tests first')
    with tempfile.TemporaryDirectory() as directory, \
            ThreadPoolExecutor(int(os.environ.get('SWIFT_TAILSCALE_JOBS') or os.cpu_count())) as pool:
        results = pool.map(lambda item: check(*item, Path(directory)), selected)
        found = set().union(*results)
    if found:
        names = '\n'.join(name for _, _, name in sorted(found))
        demangled = subprocess.run(['swift', 'demangle', '--compact'], input=names, capture_output=True, text=True,
                                   check=True).stdout.splitlines()
        for (module, kind, _), name in zip(sorted(found), demangled, strict=True):
            print(f'{module}: {kind} {name}')
    print(f'Checked {len(selected)} modules: {len(found)} affected')
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
