#!/usr/bin/env python3
"""Build or test the core with its reviewed pins, in the shared validation caches.

A shared native cache reuses dependency and core compilation in debug and ASan;
release runs have one per package. Each run replans its own build and test
executable; debug/release and sanitizer state stay separate. The core's own
packages are selected with --package-path; target/product selectors and
--show-bin-path keep path queries machine-readable for ownership probes. The
monorepo workspace runs each adapter's own make targets against these caches.
"""
import os
import subprocess
import sys
from pathlib import Path

from validation_cache import ROOT, resolution_flags, validation_scratch


def configuration_and_sanitizer(arguments):
    """The build configuration and whether ASan is requested, validating the arguments."""
    if not arguments or arguments[0] not in {'build', 'test'}:
        raise ValueError('Expected swift build or test arguments')
    if any(arg == '--scratch-path' or arg.startswith('--scratch-path=') for arg in arguments):
        raise ValueError('Validation owns the scratch path')
    if any(arg in {'--traits', '--enable-all-traits', '--disable-default-traits'}
           or arg.startswith('--traits=') for arg in arguments):
        raise ValueError('Adapters are packages; select their library products instead of traits')
    configuration = 'debug'
    sanitizers = []
    for index, arg in enumerate(arguments):
        if arg in {'-c', '--configuration'}:
            configuration = arguments[index + 1]
        elif arg.startswith('--configuration='):
            configuration = arg.split('=', 1)[1]
        if arg == '--sanitize':
            sanitizers.append(arguments[index + 1])
        elif arg.startswith('--sanitize='):
            sanitizers.append(arg.split('=', 1)[1])
    if any(value != 'address' for value in sanitizers):
        raise ValueError('Use test-tsan.py for TSan validation')
    if sanitizers and arguments[0] != 'test':
        raise ValueError('ASan validation uses swift test')
    return configuration, bool(sanitizers)


def command(arguments, package=ROOT):
    configuration, sanitized = configuration_and_sanitizer(arguments)
    scratch = validation_scratch(arguments[0], configuration, sanitized, package.name)
    return ['swift', arguments[0], '--scratch-path', str(scratch), '--package-path', str(package),
            '--build-system', 'native', '--disable-build-manifest-caching', *resolution_flags(package),
            *arguments[1:]]


def selection(arguments):
    """Consume an optional package selection instead of forwarding duplicate paths."""
    arguments = list(arguments)
    selected = ROOT
    for index in range(len(arguments) - 1, -1, -1):
        arg = arguments[index]
        if arg == '--package-path':
            selected = Path(arguments.pop(index + 1)).resolve()
            arguments.pop(index)
        elif arg.startswith('--package-path='):
            selected = Path(arg.split('=', 1)[1]).resolve()
            arguments.pop(index)
    if selected != ROOT:
        raise ValueError('This runner validates the core; an adapter runs its own make targets')
    return arguments, selected


def main(arguments):
    arguments, package = selection(arguments)
    if '--show-bin-path' not in arguments:
        # Path queries stay machine-readable; the workspace prints each adapter's header.
        print(f'{arguments[0]}: core', flush=True)
    # As in Go's integration tests: a test's node must not ask this network's router for a port mapping.
    environment = dict(os.environ)
    environment.setdefault('TS_DISABLE_PORTMAPPER', '1')
    return subprocess.run(command(arguments, package), env=environment).returncode


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, IndexError) as error:
        sys.exit(str(error))
