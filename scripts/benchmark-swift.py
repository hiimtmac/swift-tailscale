#!/usr/bin/env python3
"""Run the development benchmark package with its reviewed pins.

Benchmarks/ is its own SwiftPM package: an exact copy of the root manifest
(scripts/checks/check-package-copies.py) plus the `Benchmarks` executable and
the measurement framework, compiling the root modules from symlinked sources.
Baselines stay in the repository root's `.benchmarkBaselines`. Run serially
inside the repository's bounded validation scope.
"""
from pathlib import Path
import subprocess
import sys

from validation_cache import ROOT


def run(arguments, root=ROOT):
    if not arguments or arguments[0] not in {'build', 'run', 'package'}:
        raise ValueError('Expected swift build, run or package arguments')
    arguments = list(arguments)
    if arguments[0] == 'build' and '--product' not in arguments and '--target' not in arguments:
        arguments.extend(['--product', 'Benchmarks'])
    command = ['swift', arguments[0], '--package-path', str(root / 'Benchmarks'),
               '--force-resolved-versions', *arguments[1:]]
    result = subprocess.run(command, cwd=root).returncode
    if result == 0 and arguments[0] == 'build' and '--product' in arguments and '--show-bin-path' not in arguments:
        if arguments[arguments.index('--product') + 1] == 'Benchmarks':
            directory = Path(subprocess.check_output(command + ['--show-bin-path'], cwd=root, text=True).strip())
            baseline_alias(directory)
    return result


def baseline_alias(directory):
    # BenchmarkTool keys results by the executable basename. Keep the historical
    # measurement identity without changing any baseline, workload or metric.
    # This generated alias is not a SwiftPM product or a second compilation.
    executable = directory / 'Benchmarks'
    if not executable.is_file():
        raise ValueError(f'Missing benchmark executable: {executable}')
    alias = directory / 'TailscaleBenchmarks'
    if alias.is_symlink() and alias.readlink() == Path('Benchmarks'):
        return
    if alias.exists() or alias.is_symlink():
        alias.unlink()
    alias.symlink_to('Benchmarks')


if __name__ == '__main__':
    try:
        sys.exit(run(sys.argv[1:]))
    except (ValueError, OSError) as error:
        sys.exit(str(error))
