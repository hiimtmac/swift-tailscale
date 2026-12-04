#!/usr/bin/env python3
"""Regression checks for dependency drift and upstream change reporting."""
import sys
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


ROOT = Path(__file__).resolve().parents[2]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / ('checks' if name.startswith('check-') else '') / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


checker = module('check-new-codable-dependency')
tracker = module('check-new-codable-upstream')
preparation = module('prepare-new-codable-validation')


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'Validation/References/Dependencies').mkdir(parents=True)
        for name in ['Package.swift', 'Package.resolved', 'Validation/References/Dependencies/new-codable.json']:
            (self.root / name).write_bytes((ROOT / name).read_bytes())

    def verify(self):
        return checker.verify(self.root, self.root / 'checkouts')

    def test_reviewed_lockfile(self):
        self.verify()

    def consumer(self, identity, **updates):
        consumer = self.root / 'consumer'
        consumer.mkdir(exist_ok=True)
        lockfile = json.loads((self.root / 'Package.resolved').read_text())
        pin = next(pin for pin in lockfile['pins'] if pin['identity'] == identity)
        pin.update(updates)
        (consumer / 'Package.resolved').write_text(json.dumps(lockfile))
        return consumer

    def test_consumer_release_can_differ_from_root(self):
        consumer = self.consumer('swift-collections', state={'version': '1.7.6', 'revision': 'a' * 40})
        checkout = self.root / 'checkouts/swift-collections'
        checkout.mkdir(parents=True)
        with patch.object(checker.subprocess, 'check_output', side_effect=['a' * 40, '']):
            checker.verify(self.root, self.root / 'checkouts', consumer)
        with patch.object(checker.subprocess, 'check_output', return_value='b' * 40):
            with self.assertRaisesRegex(ValueError, 'Wrong checkout revision'):
                checker.verify(self.root, self.root / 'checkouts', consumer)

    def test_consumer_must_select_a_provider_release(self):
        consumer = self.consumer('swift-new-codable', state={'revision': 'a' * 40})
        with self.assertRaisesRegex(ValueError, 'Consumer dependency must select a release: swift-new-codable'):
            checker.verify(self.root, self.root / 'checkouts', consumer)

    def test_consumer_may_select_a_later_compatible_provider_release(self):
        consumer = self.consumer('swift-new-codable', state={'version': '0.1.1', 'revision': 'a' * 40})
        checker.verify(self.root, self.root / 'missing-checkouts', consumer)

    def test_consumer_cannot_change_dependency_origin(self):
        consumer = self.consumer('swift-collections', location='https://example.invalid/collections')
        with self.assertRaisesRegex(ValueError, 'Unreviewed consumer dependency origin'):
            checker.verify(self.root, self.root / 'checkouts', consumer)

    def test_consumer_cannot_replace_release_with_branch(self):
        consumer = self.consumer('swift-collections', state={'branch': 'main', 'revision': 'a' * 40})
        with self.assertRaisesRegex(ValueError, 'Consumer dependency must select a release'):
            checker.verify(self.root, self.root / 'checkouts', consumer)

    def test_branch_advancement_is_rejected(self):
        path = self.root / 'Package.resolved'
        lockfile = json.loads(path.read_text())
        syntax = next(pin for pin in lockfile['pins'] if pin['identity'] == 'swift-syntax')
        syntax['state']['revision'] = '0' * 40
        path.write_text(json.dumps(lockfile))
        with self.assertRaisesRegex(ValueError, 'Unreviewed dependency selection: swift-syntax'):
            self.verify()

    def test_wrong_repository_is_rejected(self):
        path = self.root / 'Package.resolved'
        lockfile = json.loads(path.read_text())
        provider = next(pin for pin in lockfile['pins'] if pin['identity'] == 'swift-new-codable')
        provider['location'] = 'https://example.invalid/swift-new-codable.git'
        path.write_text(json.dumps(lockfile))
        with self.assertRaisesRegex(ValueError, 'Unreviewed dependency origin'):
            self.verify()

    def test_floating_provider_is_rejected(self):
        path = self.root / 'Package.swift'
        version = self.verify()['version']
        requirement = '.upToNextMinor(from: "' + version + '")'
        for replacement in ('branch: "main"', 'from: "' + version + '"'):
            path.write_text((ROOT / 'Package.swift').read_text().replace(requirement, replacement))
            with self.assertRaisesRegex(ValueError, 'reviewed provider release'):
                self.verify()

    def test_unreviewed_provider_release_is_rejected(self):
        path = self.root / 'Package.resolved'
        lockfile = json.loads(path.read_text())
        provider = next(pin for pin in lockfile['pins'] if pin['identity'] == 'swift-new-codable')
        provider['state'] = {'version': '0.1.1', 'revision': 'b' * 40}
        path.write_text(json.dumps(lockfile))
        with self.assertRaisesRegex(ValueError, 'Unreviewed dependency selection: swift-new-codable'):
            self.verify()

    def test_generated_packages_use_reviewed_provider_and_syntax_release(self):
        metadata = json.loads((self.root / 'Validation/References/Dependencies/new-codable.json').read_text())
        runtime = preparation.render_manifest('Runtime', metadata)
        macros = preparation.render_manifest('Macros', metadata)
        self.assertIn('url: "' + metadata['repository'] + '.git"', runtime)
        self.assertIn('exact: "' + metadata['version'] + '"', runtime)
        self.assertNotIn('revision:', runtime)
        self.assertIn('exact: "' + metadata['dependencies']['swift-syntax']['state']['version'] + '"', macros)
        self.assertNotIn('revision:', macros)
        self.assertIn('exact: "' + metadata['dependencies']['swift-collections']['state']['version'] + '"', runtime)
        self.assertNotIn('__COLLECTIONS_', runtime)
        self.assertNotIn('__PROVIDER_', runtime)
        self.assertNotIn('__SYNTAX_', macros)

    def test_runtime_template_rejects_revision_only_collections_selection(self):
        metadata = json.loads((self.root / 'Validation/References/Dependencies/new-codable.json').read_text())
        metadata['dependencies']['swift-collections']['state'].pop('version', None)
        with self.assertRaisesRegex(ValueError, 'Collections release version'):
            preparation.render_manifest('Runtime', metadata)

    def test_macro_template_rejects_revision_only_syntax_selection(self):
        metadata = json.loads((self.root / 'Validation/References/Dependencies/new-codable.json').read_text())
        metadata['dependencies']['swift-syntax']['state'].pop('version', None)
        with self.assertRaisesRegex(ValueError, 'SwiftSyntax release version'):
            preparation.render_manifest('Macros', metadata)

    def test_routine_preparation_excludes_optional_diagnostics_and_preserves_cache(self):
        destination = self.root / 'generated'
        checkout = self.root / 'checkout'
        for directory in ('Tests/NewCodableTests/Resources/JSON', 'Tests/NewCodableTests/Resources/JSON5',
                          'Tests/NewCodableFoundation', 'Sources/NewCodableMacros',
                          'Tests/NewCodableMacrosTests'):
            (checkout / directory).mkdir(parents=True)
        (checkout / 'Package.swift').write_text('// checkout sentinel')
        for name in ('JSONUnicodeEscapeDiagnosticTests.swift', 'JSONIntegerOverflowRecoveryTests.swift',
                     'OriginalTests.swift', 'ResourceUtilities.swift'):
            (checkout / 'Tests/NewCodableTests' / name).write_text('// diagnostic fixture')
        metadata = json.loads((self.root / 'Validation/References/Dependencies/new-codable.json').read_text())
        with patch.object(preparation, 'PACKAGE_ROOT', destination), patch.object(preparation, 'CHECKOUT', checkout):
            preparation.prepare(metadata)
            self.assertFalse((destination / 'Runtime/Tests').exists())
            self.assertFalse((destination / 'Macros').exists())
            regressions = destination / 'Runtime/RegressionTests'
            self.assertEqual({path.name for path in regressions.iterdir()}, {
                'RegressionTests.swift', 'JSONUnicodeEscapeDiagnosticTests.swift',
                'JSONIntegerOverflowRecoveryTests.swift'})
            self.assertTrue((destination / 'Runtime/OverflowProbe/OverflowProbe.swift').is_file())
            manifest = destination / 'Runtime/Package.swift'
            resolved = destination / 'Runtime/Package.resolved'
            original = (manifest.stat().st_mtime_ns, resolved.stat().st_mtime_ns)
            preparation.prepare(metadata)
            self.assertEqual(original, (manifest.stat().st_mtime_ns, resolved.stat().st_mtime_ns))
            preparation.prepare(metadata, diagnostics=True)
            for name in ('Runtime/Tests/FoundationAdapters', 'Runtime/Tests/Resources/JSON',
                         'Runtime/Tests/Resources/JSON5', 'Macros/Sources/NewCodableMacros',
                         'Macros/Tests/NewCodableMacrosTests'):
                self.assertTrue((destination / name).is_dir(), name)
            self.assertTrue((destination / 'Macros/Package.swift').is_file())
            self.assertTrue((destination / 'Runtime/Tests/OriginalTests.swift').is_symlink())
            self.assertFalse((destination / 'Runtime/Tests/ResourceUtilities.swift').exists())
            diagnostic_manifest = (destination / 'Macros/Package.swift').stat().st_mtime_ns
            preparation.prepare(metadata)
            self.assertEqual(diagnostic_manifest, (destination / 'Macros/Package.swift').stat().st_mtime_ns)

    def test_preparation_refuses_missing_fork_regressions(self):
        checkout = self.root / 'checkout'
        checkout.mkdir()
        (checkout / 'Package.swift').write_text('// checkout sentinel')
        metadata = json.loads((self.root / 'Validation/References/Dependencies/new-codable.json').read_text())
        with patch.object(preparation, 'CHECKOUT', checkout), patch.object(
                preparation, 'PACKAGE_ROOT', self.root / 'generated'):
            with self.assertRaisesRegex(ValueError, 'Missing reviewed fork regression'):
                preparation.prepare(metadata)

    def test_manifest_and_source_changes_are_reported(self):
        original = {'tree': [
            {'path': 'Package.swift', 'type': 'blob', 'sha': 'manifest-old'},
            {'path': 'LICENSE.md', 'type': 'blob', 'sha': 'license-old'},
            {'path': 'Sources/NewCodable/Old.swift', 'type': 'blob', 'sha': 'removed'},
            {'path': 'README.md', 'type': 'blob', 'sha': 'readme-old'},
        ]}
        candidate = {'tree': [
            {'path': 'Package.swift', 'type': 'blob', 'sha': 'manifest-new'},
            {'path': 'LICENSE.md', 'type': 'blob', 'sha': 'license-new'},
            {'path': 'Sources/NewCodable/New.swift', 'type': 'blob', 'sha': 'added'},
            {'path': 'README.md', 'type': 'blob', 'sha': 'readme-new'},
        ]}
        self.assertEqual(tracker.changes(original, candidate), {
            'added': ['Sources/NewCodable/New.swift'],
            'removed': ['Sources/NewCodable/Old.swift'],
            'modified': ['LICENSE.md', 'Package.swift'],
        })
        truncated = copy.deepcopy(candidate)
        truncated['truncated'] = True
        with self.assertRaisesRegex(ValueError, 'freshness is unknown'):
            tracker.changes(original, truncated)

    def test_upstream_tracker_compares_a_moved_ref_with_its_baseline(self):
        trees = {
            'base': {'tree': [{'path': 'Sources/NewCodable/A.swift', 'type': 'blob', 'sha': 'old'}]},
            'head-tree': {'tree': [{'path': 'Sources/NewCodable/A.swift', 'type': 'blob', 'sha': 'new'}]},
        }
        requests = []

        def answer(url):
            requests.append(url.removeprefix('https://api.github.com/repos/swiftlang/swift-foundation'))
            if '/commits/' in url:
                return {'sha': 'head', 'commit': {'tree': {'sha': 'head-tree'}}}
            return trees[url.split('/git/trees/')[1].split('?')[0]]

        with patch.object(tracker, 'get_json', side_effect=answer):
            revision, delta = tracker.compare('https://github.com/swiftlang/swift-foundation',
                                              'experimental/new-codable', 'base')
        self.assertEqual(revision, 'head')
        self.assertEqual(delta, {'added': [], 'removed': [], 'modified': ['Sources/NewCodable/A.swift']})
        self.assertEqual(requests[0], '/commits/experimental%2Fnew-codable')
        # An unmoved ref needs only the commit lookup.
        with patch.object(tracker, 'get_json', return_value={'sha': 'base'}) as lookup:
            self.assertEqual(tracker.compare('https://github.com/swiftlang/swift-foundation', 'main', 'base'),
                             ('base', {'added': [], 'removed': [], 'modified': []}))
        self.assertEqual(lookup.call_count, 1)

    def test_tracker_reports_only_newer_package_releases(self):
        pages = [[{'name': name} for name in ['0.1.0', '0.0.9', 'latest', '0.1.10'] + ['x'] * 96],
                 [{'name': '0.2.0'}, {'name': '1.0.0-beta'}, {'name': '0.1.2'}]]
        with patch.object(tracker, 'get_json', side_effect=pages) as lookup:
            self.assertEqual(tracker.newer_releases('https://github.com/hiimtmac/swift-new-codable', '0.1.0'),
                             ['0.1.2', '0.1.10', '0.2.0'])
        self.assertIn('/repos/hiimtmac/swift-new-codable/tags?per_page=100&page=2', lookup.call_args_list[1][0][0])
        with self.assertRaisesRegex(ValueError, 'not a release'):
            tracker.newer_releases('https://github.com/hiimtmac/swift-new-codable', 'main')

    def test_metadata_records_the_upstream_base(self):
        metadata = json.loads((ROOT / 'Validation/References/Dependencies/new-codable.json').read_text())
        upstream = metadata['upstream']
        self.assertEqual(upstream['repository'], 'https://github.com/swiftlang/swift-foundation')
        self.assertRegex(upstream['base'], r'^[0-9a-f]{40}$')


if __name__ == '__main__':
    unittest.main()
