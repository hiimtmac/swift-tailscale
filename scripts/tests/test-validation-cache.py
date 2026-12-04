#!/usr/bin/env python3
"""Check configuration isolation and generated-input stability without compiling."""
import sys
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


from validation_cache import cache_path, refresh_resolution, write_if_changed

spec = importlib.util.spec_from_file_location('validation_swift', Path(__file__).resolve().parents[1] / 'validation-swift.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class ValidationCacheTests(unittest.TestCase):
    def test_compiler_key_tracks_driver_and_release(self):
        from validation_cache import compiler_key
        with patch('validation_cache.shutil.which', return_value='/toolchain-a/swiftc'), \
                patch('validation_cache.subprocess.check_output', return_value='Swift 6.4.1\nTarget: host'):
            original = compiler_key()
            self.assertEqual(original, compiler_key())
        with patch('validation_cache.shutil.which', return_value='/toolchain-b/swiftc'), \
                patch('validation_cache.subprocess.check_output', return_value='Swift 6.4.1\nTarget: host'):
            self.assertNotEqual(original, compiler_key())
        with patch('validation_cache.shutil.which', return_value='/toolchain-a/swiftc'), \
                patch('validation_cache.subprocess.check_output', return_value='Swift 6.5\nTarget: host'):
            self.assertNotEqual(original, compiler_key())

    def test_configuration_and_toolchain_isolation(self):
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            paths = {cache_path(package, profile) for package in ['root', 'interop', 'fuzzing', 'runtime', 'macros']
                     for profile in ['build', 'test', 'asan', 'fuzz']}
            self.assertEqual(len(paths), 20)
            original = cache_path('root', 'test')
            self.assertEqual(original, cache_path('root', 'test'))
        with patch('validation_cache.compiler_key', return_value='compiler-b'):
            self.assertNotEqual(original, cache_path('root', 'test'))

    def test_runner_preserves_flags_and_separates_sanitizer_and_testability(self):
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            paths = set()
            for arguments in [
                ['build', '--jobs', '1', '-c', 'release'],
                ['test', '--jobs', '1', '--no-parallel', '-c', 'release'],
                ['test', '--jobs', '1', '--no-parallel', '--sanitize', 'address'],
            ]:
                result = runner.command(arguments)
                self.assertEqual(result[0:2], ['swift', arguments[0]])
                # Native owner commands retain reviewed pins without integration traits.
                self.assertEqual(result[result.index('--force-resolved-versions') + 1:], arguments[1:])
                self.assertNotIn('--traits', result)
                paths.add(result[3])
            with self.assertRaises(ValueError):
                runner.command(['build', '--traits', 'Hummingbird'])
            self.assertEqual(len(paths), 3)
            sanitized = ['test', '--jobs', '1', '--no-parallel', '--sanitize', 'address']
            for preference in ['--enable-experimental-prebuilts', '--disable-experimental-prebuilts']:
                arguments = [*sanitized, preference]
                result = runner.command(arguments)
                self.assertEqual(result[3], runner.command(sanitized)[3])
                self.assertEqual(result[result.index('--force-resolved-versions') + 1:], arguments[1:])
            for args in [['test', '--sanitize=thread'], ['build', '--sanitize=address'],
                         ['test', '--scratch-path=other']]:
                with self.assertRaises(ValueError):
                    runner.command(args)

    def test_focused_owner_selection_consumes_the_path(self):
        owner = runner.ROOT.parent / 'swift-tailscale-ssh'
        arguments, owners = runner.selection(['test', '--package-path', str(owner), '--filter', 'EOFTests'])
        self.assertEqual(owners, [owner])
        self.assertEqual(arguments, ['test', '--filter', 'EOFTests'])
        self.assertEqual(runner.selection(['build'])[1], runner.validation_paths())
        for query in [['--show-bin-path'], ['--target', 'Bits'], ['--product=Tailscale']]:
            self.assertEqual(runner.selection(['build', *query])[1], [runner.ROOT])
        with self.assertRaises(ValueError):
            runner.selection(['test', '--package-path=/tmp/unowned-validation-package'])

    def test_root_debug_and_release_build_state_is_isolated(self):
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            for operation in ['build', 'test']:
                debug = runner.command([operation, '--jobs', '1'])
                for release_flags in [['-c', 'release'], ['--configuration', 'release'],
                                      ['--configuration=release']]:
                    release = runner.command([operation, '--jobs', '1', *release_flags])
                    self.assertNotEqual(debug[3], release[3])

    def test_release_packages_do_not_share_build_state(self):
        owner = runner.ROOT.parent / 'swift-tailscale-ssh'
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            for operation in ['build', 'test']:
                release = [operation, '--jobs', '1', '-c', 'release']
                self.assertNotEqual(runner.command(release)[3], runner.command(release, owner)[3])
                debug = [operation, '--jobs', '1']
                self.assertEqual(runner.command(debug)[3], runner.command(debug, owner)[3])
            sanitized = ['test', '--sanitize', 'address']
            self.assertEqual(runner.command(sanitized)[3], runner.command(sanitized, owner)[3])

    def test_tooling_configurations_do_not_share_build_state(self):
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            for package in ['interop', 'fuzzing', 'packages']:
                self.assertNotEqual(cache_path(package, 'build', 'debug'),
                                    cache_path(package, 'build', 'release'))
                self.assertNotEqual(cache_path(package, 'build'), cache_path(package, 'asan'))

    def test_unchanged_generation_preserves_inode_and_timestamp(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'Package.swift'
            self.assertTrue(write_if_changed(path, b'manifest'))
            before = path.stat()
            self.assertFalse(write_if_changed(path, b'manifest'))
            self.assertEqual((before.st_ino, before.st_mtime_ns),
                             (path.stat().st_ino, path.stat().st_mtime_ns))
            self.assertTrue(write_if_changed(path, b'changed manifest'))
            self.assertEqual(path.read_bytes(), b'changed manifest')

    def test_resolved_subset_is_stable_and_updates_reviewed_pins(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'root.json'
            child = Path(directory) / 'Package.resolved'
            syntax = {'identity': 'swift-syntax', 'state': {'revision': 'a'}}
            provider = {'identity': 'swift-new-codable', 'state': {'revision': 'b'}}
            root.write_text(json.dumps({'version': 3, 'originHash': 'root', 'pins': [syntax, provider]}))
            refresh_resolution(child, root)
            self.assertEqual(child.read_bytes(), root.read_bytes())
            child.write_text(json.dumps({'version': 3, 'originHash': 'child', 'pins': [syntax]}))
            before = child.stat().st_mtime_ns
            refresh_resolution(child, root)
            self.assertEqual(child.stat().st_mtime_ns, before)
            syntax['state']['revision'] = 'new'
            root.write_text(json.dumps({'version': 3, 'originHash': 'root', 'pins': [syntax, provider]}))
            refresh_resolution(child, root)
            self.assertEqual(json.loads(child.read_text()),
                             {'version': 3, 'originHash': 'child', 'pins': [syntax]})
            refresh_resolution(child, root, manifest_changed=True)
            self.assertEqual(child.read_bytes(), root.read_bytes())

    def test_unreviewed_generated_pin_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'root.json'
            child = Path(directory) / 'Package.resolved'
            root.write_text('{"pins": []}')
            child.write_text('{"pins": [{"identity": "unreviewed"}]}')
            with self.assertRaisesRegex(ValueError, 'Unreviewed'):
                refresh_resolution(child, root)


if __name__ == '__main__':
    unittest.main()
