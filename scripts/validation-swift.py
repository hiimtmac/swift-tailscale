#!/usr/bin/env python3
"""Build/test core, colocated adapters and application packages serially with reviewed pins.

A shared native cache reuses dependency/core compilation in debug and ASan; each
release package has its own. Each package replans its own build and test
executable; debug/release and sanitizer state stay separate.
Browser host resources use the WASI runner; its core networking tests run here.
Use --package-path for a focused native owner; the default visits every owner.
Target/product selectors and --show-bin-path default to core; path queries
remain machine-readable for ownership probes.
"""
import os
import subprocess
import sys
from pathlib import Path

from adapter_packages import validation_paths
from validation_cache import ROOT, cache_path


def command(arguments, package=ROOT):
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
    # Native debug builds already emit testable modules; share their providers.
    profile = 'build'
    if sanitizers:
        profile = 'asan'
    elif configuration != 'debug' and arguments[0] == 'test':
        profile = 'test'
    scratch = cache_path('packages', profile, configuration)
    # Release graphs differ between packages: Tailcat linked NewCodableMacros-tool
    # against SwiftSyntax objects from the previous package's graph. Debug
    # and ASan keep sharing dependency and core compilation.
    if configuration == 'release':
        scratch /= package.name
    return ['swift', arguments[0], '--scratch-path', str(scratch),
            '--package-path', str(package), '--build-system', 'native',
            '--disable-build-manifest-caching', '--force-resolved-versions', *arguments[1:]]


def environment(arguments, package):
    """Apply a package's reviewed LeakSanitizer suppressions to its ASan run only."""
    suppressions = package / 'scripts/lsan-suppressions.txt'
    if not any(arg == '--sanitize' or arg.startswith('--sanitize=') for arg in arguments) or not suppressions.is_file():
        return None
    env = dict(os.environ)
    env['LSAN_OPTIONS'] = ':'.join(filter(None, [env.get('LSAN_OPTIONS'), f'suppressions={suppressions}',
                                                 'print_suppressions=1']))
    return env


def selection(arguments):
    """Consume an optional owner selection instead of forwarding duplicate paths."""
    arguments = list(arguments)
    selected = None
    for index in range(len(arguments) - 1, -1, -1):
        arg = arguments[index]
        if arg == '--package-path':
            selected = Path(arguments.pop(index + 1)).resolve()
            arguments.pop(index)
        elif arg.startswith('--package-path='):
            selected = Path(arg.split('=', 1)[1]).resolve()
            arguments.pop(index)
    packages = validation_paths()
    if selected is None and any(arg == flag or arg.startswith(flag + '=')
                                for arg in arguments for flag in ('--show-bin-path', '--target', '--product')):
        packages = [ROOT]
    if selected is not None:
        if selected not in packages:
            raise ValueError('Select core, a native adapter or an application package; other consumers use their own runner')
        packages = [selected]
    return arguments, packages


def main(arguments):
    arguments, packages = selection(arguments)
    if '--show-bin-path' not in arguments:
        # Benchmarks, Interop and Fuzzing compile copies of the root manifest and shared
        # fixtures, but no build or test here compiles them; catch drift before building.
        copies = subprocess.run([sys.executable, str(ROOT / 'scripts/checks/check-package-copies.py')])
        if copies.returncode:
            return copies.returncode
    for package in packages:
        invocation = command(arguments, package)
        if '--show-bin-path' not in arguments:
            print(f"{arguments[0]}: {package.name if package != ROOT else 'core'}", flush=True)
        result = subprocess.run(invocation, env=environment(arguments, package))
        if '--show-bin-path' in arguments:
            return result.returncode
        verification = subprocess.run([
            sys.executable, str(ROOT / 'scripts/checks/check-new-codable-dependency.py'),
            '--checkout-root', str(Path(invocation[3]) / 'checkouts')], stdout=sys.stderr)
        if result.returncode or verification.returncode:
            return result.returncode or verification.returncode
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, IndexError) as error:
        sys.exit(str(error))
