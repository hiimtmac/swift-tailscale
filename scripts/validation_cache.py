#!/usr/bin/env python3
"""Persistent validation outputs; this does not enable compiler/CAS caching.

The swiftbuild backend needs separate debug/release build state as well as
output folders. Native SwiftPM already preserves both configurations in its
scratch directories. Profiles separate testability and instrumentation. The
scratches that packages share are also keyed by the core's reviewed pins;
source changes remain the build system's responsibility.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def resolution_flags(package):
    """SwiftPM flags for building `package` with its reviewed pins.

    The core and its own validation, benchmark and interop packages track a
    lockfile and resolve only from it. Any other package, such as an adapter,
    resolves from its manifest; a workspace that seeds its lockfile passes the
    flag itself.
    """
    package = Path(package).resolve()
    return ['--force-resolved-versions'] if package == ROOT or ROOT in package.parents else []


def compiler_key():
    # Preserve the existing TSan key. The compiler path distinguishes installed
    # toolchains; the version includes the reviewed release/build identifier.
    compiler = shutil.which('swiftc')
    version = subprocess.check_output(['swift', '--version'], text=True).splitlines()[0]
    return hashlib.sha256(f'{compiler}\n{version}'.encode()).hexdigest()[:12]


def pins_key(lockfile=ROOT / 'Package.resolved'):
    """Identifies the core's reviewed pins: what they resolve to, not the file's bytes.

    SwiftPM rewrites a lockfile's origin hash when only the manifest changes,
    which must not start a cold build.
    """
    pins = sorted((pin['identity'], pin['state']) for pin in json.loads(lockfile.read_text())['pins'])
    return hashlib.sha256(json.dumps(pins, sort_keys=True).encode()).hexdigest()[:12]


def cache_path(package, profile, configuration='debug'):
    if configuration not in {'debug', 'release'}:
        raise ValueError(f'Unsupported configuration: {configuration}')
    # swiftbuild shares intermediate state across configurations even though its
    # final output folders differ. Switching can relink macros and recompile
    # SwiftSyntax/consumers; preserve the whole release build state separately.
    if package in {'root', 'packages', 'interop', 'fuzzing'} and configuration != 'debug':
        profile += '-' + configuration
    # Every package shares these scratches. Objects built against earlier provider
    # pins survived a lockfile change there and crashed an adapter's tests, so new
    # pins start a new scratch. Release scratches belong to one package each.
    if package == 'packages' and configuration == 'debug':
        profile += '-' + pins_key()
    return ROOT / '.build/validation' / compiler_key() / package / profile


def validation_scratch(operation, configuration, sanitized, package_name):
    """The shared validation cache for one build or test configuration of a package.

    Native debug builds already emit testable modules, so debug builds and tests
    share their providers, and ASan runs share one sanitizer cache, both keyed by
    the core's reviewed pins. Release graphs
    differ between packages (Tailcat linked a JSON macros tool against SwiftSyntax
    objects from the previous package's graph), so each package has its own.
    """
    profile = 'asan' if sanitized else 'test' if configuration != 'debug' and operation == 'test' else 'build'
    scratch = cache_path('packages', profile, configuration)
    if configuration == 'release':
        scratch /= package_name
    return scratch


def write_if_changed(path, contents):
    if path.exists() and path.read_bytes() == contents:
        return False
    path.write_bytes(contents)
    return True


def refresh_resolution(path, reviewed, *, manifest_changed=False):
    if manifest_changed or not path.exists():
        write_if_changed(path, reviewed.read_bytes())
        return
    # SwiftPM prunes unused pins and gives each generated manifest an originHash.
    # Preserve that resolved subset instead of repeatedly seeding the root graph.
    current = json.loads(path.read_text())
    pins = {pin['identity']: pin for pin in json.loads(reviewed.read_text())['pins']}
    selected = []
    for pin in current['pins']:
        if pin['identity'] not in pins:
            raise ValueError(f"Unreviewed generated-package dependency: {pin['identity']}")
        selected.append(pins[pin['identity']])
    if selected != current['pins']:
        current['pins'] = selected
        write_if_changed(path, (json.dumps(current, indent=2) + '\n').encode())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package', choices=['root', 'packages', 'interop', 'fuzzing'])
    parser.add_argument('profile', choices=['build', 'test', 'asan', 'fuzz'])
    parser.add_argument('--configuration', choices=['debug', 'release'], default='debug')
    args = parser.parse_args()
    print(cache_path(args.package, args.profile, args.configuration))
