#!/usr/bin/env python3
"""Prepare project regressions and retained diagnostic links from the reviewed checkout.

No upstream source or manifest is copied or patched. Routine preparation creates
only project/fork regressions and OverflowProbe. --diagnostics also prepares the
original test/adapter links and macro package for explicit source diagnostics.
Application code uses the remote product.
"""
import argparse
import importlib.util
from pathlib import Path
import re
from validation_cache import refresh_resolution, write_if_changed

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = ROOT / '.build/new-codable-validation'
CHECKOUT = ROOT / '.build/checkouts/swift-new-codable'


def link(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        if path.resolve() == source.resolve():
            return
        path.unlink()
    if path.exists():
        raise ValueError(f'Refusing to replace a non-generated path: {path}')
    path.symlink_to(source, target_is_directory=source.is_dir())


def render_manifest(kind, metadata):
    syntax = metadata['dependencies']['swift-syntax']['state']
    if any(re.fullmatch('[0-9a-f]{40}', value) is None
           for value in (metadata['revision'], syntax['revision'])):
        raise ValueError('Expected exact Git revisions')
    if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', metadata.get('version', '')) is None:
        raise ValueError('Expected an exact New Codable release version')
    version = syntax.get('version', '')
    if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is None:
        raise ValueError('Expected an exact SwiftSyntax release version')
    collections_version = metadata['dependencies']['swift-collections']['state'].get('version', '')
    if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', collections_version) is None:
        raise ValueError('Expected an exact Collections release version')
    substitutions = {
        '__PROVIDER_URL__': metadata['repository'].removesuffix('.git') + '.git',
        '__PROVIDER_VERSION__': metadata['version'],
        '__SYNTAX_VERSION__': version,
        '__COLLECTIONS_VERSION__': collections_version,
    }
    manifest = (ROOT / f'scripts/new-codable/{kind}Package.swift').read_text()
    for placeholder, value in substitutions.items():
        manifest = manifest.replace(placeholder, value)
    return manifest


def prepare(metadata, *, diagnostics=False):
    if not (CHECKOUT / 'Package.swift').is_file():
        raise ValueError('Resolve the root package before preparing validation packages')
    for kind in (('Runtime', 'Macros') if diagnostics else ('Runtime',)):
        directory = PACKAGE_ROOT / kind
        directory.mkdir(parents=True, exist_ok=True)
        manifest = render_manifest(kind, metadata)
        changed = write_if_changed(directory / 'Package.swift', manifest.encode())
        refresh_resolution(directory / 'Package.resolved', ROOT / 'Package.resolved',
                           manifest_changed=changed)
    link(PACKAGE_ROOT / 'Runtime/OverflowProbe/OverflowProbe.swift',
         ROOT / 'scripts/new-codable/OverflowProbe.swift')
    link(PACKAGE_ROOT / 'Runtime/RegressionTests/RegressionTests.swift',
         ROOT / 'scripts/new-codable/RegressionTests.swift')
    # Only the two focused fork-fix suites join our retained regressions.
    for name in ('JSONUnicodeEscapeDiagnosticTests.swift', 'JSONIntegerOverflowRecoveryTests.swift'):
        source = CHECKOUT / 'Tests/NewCodableTests' / name
        if not source.is_file():
            raise ValueError(f'Missing reviewed fork regression: {source}')
        link(PACKAGE_ROOT / 'Runtime/RegressionTests' / name, source)
    if diagnostics:
        prepare_diagnostics()


def prepare_diagnostics():
    tests = PACKAGE_ROOT / 'Runtime/Tests'
    # ResourceUtilities is packaging code, replaced by the same project-owned
    # toolchain adapter/resource helper used in the validated local-provider suite.
    sources = [source for source in sorted((CHECKOUT / 'Tests/NewCodableTests').glob('*.swift'))
               if source.name != 'ResourceUtilities.swift']
    expected = {source.name for source in sources} | {'IntegrationSupport.swift'}
    for old in tests.glob('*.swift'):
        if old.name not in expected:
            if not old.is_symlink():
                raise ValueError(f'Refusing to remove a non-generated source: {old}')
            old.unlink()
    for source in sources:
        link(tests / source.name, source)
    # The package generates Apple's Foundation integration for its own tests.
    link(tests / 'FoundationAdapters', CHECKOUT / 'Tests/NewCodableFoundation')
    link(tests / 'IntegrationSupport.swift', ROOT / 'scripts/new-codable/IntegrationSupport.swift')
    for kind in ('JSON', 'JSON5'):
        link(tests / 'Resources' / kind, CHECKOUT / 'Tests/NewCodableTests/Resources' / kind)
    link(PACKAGE_ROOT / 'Macros/Sources/NewCodableMacros', CHECKOUT / 'Sources/NewCodableMacros')
    link(PACKAGE_ROOT / 'Macros/Tests/NewCodableMacrosTests', CHECKOUT / 'Tests/NewCodableMacrosTests')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--diagnostics', action='store_true',
                        help='also prepare original runtime resources and the macro source diagnostic')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('dependency', ROOT / 'scripts/checks/check-new-codable-dependency.py')
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    metadata = checker.verify(ROOT, CHECKOUT.parent)
    prepare(metadata, diagnostics=args.diagnostics)
    scope = 'project runtime regressions and OverflowProbe'
    if args.diagnostics:
        scope += ', original test/adapter links and macro source diagnostic'
    print(f'Prepared {scope} from {metadata["revision"]} in {PACKAGE_ROOT}')


if __name__ == '__main__':
    main()
