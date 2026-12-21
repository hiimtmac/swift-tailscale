#!/usr/bin/env python3
"""Regression checks for swift-serialization upstream change reporting."""
import sys
import copy
import importlib.util
import json
from pathlib import Path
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


tracker = module('check-serialization-upstream')


class DependencyTests(unittest.TestCase):
    def test_manifest_and_source_changes_are_reported(self):
        original = {'tree': [
            {'path': 'Package.swift', 'type': 'blob', 'sha': 'manifest-old'},
            {'path': 'LICENSE.md', 'type': 'blob', 'sha': 'license-old'},
            {'path': 'Sources/SerializationJSON/Old.swift', 'type': 'blob', 'sha': 'removed'},
            {'path': 'README.md', 'type': 'blob', 'sha': 'readme-old'},
        ]}
        candidate = {'tree': [
            {'path': 'Package.swift', 'type': 'blob', 'sha': 'manifest-new'},
            {'path': 'LICENSE.md', 'type': 'blob', 'sha': 'license-new'},
            {'path': 'Sources/SerializationJSON/New.swift', 'type': 'blob', 'sha': 'added'},
            {'path': 'README.md', 'type': 'blob', 'sha': 'readme-new'},
        ]}
        self.assertEqual(tracker.changes(original, candidate), {
            'added': ['Sources/SerializationJSON/New.swift'],
            'removed': ['Sources/SerializationJSON/Old.swift'],
            'modified': ['LICENSE.md', 'Package.swift'],
        })
        truncated = copy.deepcopy(candidate)
        truncated['truncated'] = True
        with self.assertRaisesRegex(ValueError, 'freshness is unknown'):
            tracker.changes(original, truncated)

    def test_upstream_tracker_compares_a_moved_ref_with_its_baseline(self):
        trees = {
            'base': {'tree': [{'path': 'Sources/SerializationJSON/A.swift', 'type': 'blob', 'sha': 'old'}]},
            'head-tree': {'tree': [{'path': 'Sources/SerializationJSON/A.swift', 'type': 'blob', 'sha': 'new'}]},
        }
        requests = []

        def answer(url):
            requests.append(url.removeprefix('https://api.github.com/repos/swiftlang/swift-serialization'))
            if '/commits/' in url:
                return {'sha': 'head', 'commit': {'tree': {'sha': 'head-tree'}}}
            return trees[url.split('/git/trees/')[1].split('?')[0]]

        with patch.object(tracker, 'get_json', side_effect=answer):
            revision, delta = tracker.compare('https://github.com/swiftlang/swift-serialization',
                                              'feature/x', 'base')
        self.assertEqual(revision, 'head')
        self.assertEqual(delta, {'added': [], 'removed': [], 'modified': ['Sources/SerializationJSON/A.swift']})
        self.assertEqual(requests[0], '/commits/feature%2Fx')
        # An unmoved ref needs only the commit lookup.
        with patch.object(tracker, 'get_json', return_value={'sha': 'base'}) as lookup:
            self.assertEqual(tracker.compare('https://github.com/swiftlang/swift-serialization', 'main', 'base'),
                             ('base', {'added': [], 'removed': [], 'modified': []}))
        self.assertEqual(lookup.call_count, 1)

    def test_tracker_reports_only_newer_package_releases(self):
        pages = [[{'name': name} for name in ['0.1.0', '0.0.9', 'latest', '0.1.10'] + ['x'] * 96],
                 [{'name': '0.2.0'}, {'name': '1.0.0-beta'}, {'name': '0.1.2'}]]
        with patch.object(tracker, 'get_json', side_effect=pages) as lookup:
            self.assertEqual(tracker.newer_releases('https://github.com/hiimtmac/swift-serialization', '0.1.0'),
                             ['0.1.2', '0.1.10', '0.2.0'])
        self.assertIn('/repos/hiimtmac/swift-serialization/tags?per_page=100&page=2', lookup.call_args_list[1][0][0])
        with self.assertRaisesRegex(ValueError, 'not a release'):
            tracker.newer_releases('https://github.com/hiimtmac/swift-serialization', 'main')

    def test_metadata_records_the_upstream_base(self):
        metadata = json.loads((ROOT / 'Validation/References/Dependencies/serialization.json').read_text())
        upstream = metadata['upstream']
        self.assertEqual(metadata['repository'], 'https://github.com/hiimtmac/swift-serialization')
        self.assertEqual(upstream['repository'], 'https://github.com/swiftlang/swift-serialization')
        self.assertEqual(upstream['branch'], 'main')
        self.assertRegex(upstream['base'], r'^[0-9a-f]{40}$')
        self.assertIsNotNone(tracker.release(upstream['release']))


if __name__ == '__main__':
    unittest.main()
