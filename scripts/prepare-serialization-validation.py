#!/usr/bin/env python3
"""Prepare the project regressions and overflow probe from the resolved checkout.

No upstream source or manifest is copied or patched. Preparation renders the
runtime validation package, links our regressions and OverflowProbe, and links
the fork's focused fix suites from the resolved checkout. The provider's own
suites run in the fork; application code uses the remote products.
"""
import argparse
import json
from pathlib import Path
import re
from validation_cache import refresh_resolution, write_if_changed

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = ROOT / '.build/serialization-validation'
CHECKOUT = ROOT / '.build/checkouts/swift-serialization'
# The fork's fixes, until upstream merges them: Unicode-escape diagnostics,
# integer overflow recovery and non-string object keys.
FORK_REGRESSIONS = ('JSONUnicodeEscapeDiagnosticTests.swift', 'JSONIntegerOverflowRecoveryTests.swift',
                    'JSONNonStringKeyTests.swift')


def link(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        if path.resolve() == source.resolve():
            return
        path.unlink()
    if path.exists():
        raise ValueError(f'Refusing to replace a non-generated path: {path}')
    path.symlink_to(source, target_is_directory=source.is_dir())


def resolved_pins(lockfile=ROOT / 'Package.resolved'):
    return {pin['identity']: pin['state'] for pin in json.loads(lockfile.read_text())['pins']}


def render_manifest(kind, repository, pins):
    """The validation packages require exactly the root lockfile's releases."""
    versions = {}
    for identity in ('swift-serialization', 'swift-syntax', 'swift-collections'):
        version = pins.get(identity, {}).get('version', '')
        if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None:
            raise ValueError(f'Expected an exact {identity} release in Package.resolved')
        versions[identity] = version
    substitutions = {
        '__PROVIDER_URL__': repository.removesuffix('.git') + '.git',
        '__PROVIDER_VERSION__': versions['swift-serialization'],
        '__SYNTAX_VERSION__': versions['swift-syntax'],
        '__COLLECTIONS_VERSION__': versions['swift-collections'],
    }
    manifest = (ROOT / f'scripts/serialization/{kind}Package.swift').read_text()
    for placeholder, value in substitutions.items():
        manifest = manifest.replace(placeholder, value)
    return manifest


def prepare(repository, pins):
    if not (CHECKOUT / 'Package.swift').is_file():
        raise ValueError('Resolve the root package before preparing validation packages')
    directory = PACKAGE_ROOT / 'Runtime'
    directory.mkdir(parents=True, exist_ok=True)
    manifest = render_manifest('Runtime', repository, pins)
    changed = write_if_changed(directory / 'Package.swift', manifest.encode())
    refresh_resolution(directory / 'Package.resolved', ROOT / 'Package.resolved',
                       manifest_changed=changed)
    link(PACKAGE_ROOT / 'Runtime/OverflowProbe/OverflowProbe.swift',
         ROOT / 'scripts/serialization/OverflowProbe.swift')
    link(PACKAGE_ROOT / 'Runtime/RegressionTests/RegressionTests.swift',
         ROOT / 'scripts/serialization/RegressionTests.swift')
    # Only the fork's focused fix suites join our retained regressions.
    for name in FORK_REGRESSIONS:
        source = CHECKOUT / 'Tests/SerializationTests' / name
        if not source.is_file():
            raise ValueError(f'Missing reviewed fork regression: {source}')
        link(PACKAGE_ROOT / 'Runtime/RegressionTests' / name, source)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    metadata = json.loads((ROOT / 'Validation/References/Dependencies/serialization.json').read_text())
    pins = resolved_pins()
    prepare(metadata['repository'], pins)
    print(f'Prepared project runtime regressions and OverflowProbe from '
          f'{pins["swift-serialization"]["revision"]} in {PACKAGE_ROOT}')


if __name__ == '__main__':
    main()
