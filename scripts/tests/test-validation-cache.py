#!/usr/bin/env python3
"""Check configuration isolation and generated-input stability without compiling."""
import sys
import importlib.util
import json
import os
import shlex
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


from validation_cache import cache_path, pins_key, refresh_resolution, write_if_changed

spec = importlib.util.spec_from_file_location('validation_swift', Path(__file__).resolve().parents[1] / 'validation-swift.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def scratch_path(command):
    """The scratch path of a swift command or of an adapter's make command."""
    if command[0] == 'make':
        command = shlex.split(command[-1].removeprefix('ARGS=').replace('$$', '$'))
    return command[command.index('--scratch-path') + 1]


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
            paths = {cache_path(package, profile) for package in ['root', 'interop', 'fuzzing']
                     for profile in ['build', 'test', 'asan', 'fuzz']}
            self.assertEqual(len(paths), 12)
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

    def test_runner_validates_only_the_core(self):
        arguments, package = runner.selection(['test', '--package-path', str(runner.ROOT), '--filter', 'EOFTests'])
        self.assertEqual((arguments, package), (['test', '--filter', 'EOFTests'], runner.ROOT))
        self.assertEqual(runner.selection(['build'])[1], runner.ROOT)
        # An adapter, or any other package, runs its own make targets.
        for other in ['/tmp/unowned-validation-package', str(runner.ROOT.parent / 'swift-tailscale-example')]:
            with self.subTest(package=other), self.assertRaisesRegex(ValueError, 'validates the core'):
                runner.selection(['test', f'--package-path={other}'])
        with patch('validation_cache.compiler_key', return_value='compiler-a'), \
                patch.object(runner.subprocess, 'run', return_value=runner.subprocess.CompletedProcess([], 3)) as run:
            self.assertEqual(runner.main(['build']), 3)
            self.assertEqual(run.call_args.args[0][:2], ['swift', 'build'])

    def test_root_debug_and_release_build_state_is_isolated(self):
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            for operation in ['build', 'test']:
                debug = runner.command([operation, '--jobs', '1'])
                for release_flags in [['-c', 'release'], ['--configuration', 'release'],
                                      ['--configuration=release']]:
                    release = runner.command([operation, '--jobs', '1', *release_flags])
                    self.assertNotEqual(debug[3], release[3])

    def test_release_packages_do_not_share_build_state(self):
        from validation_cache import validation_scratch
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            for operation in ['build', 'test']:
                # Release graphs differ between packages; debug and ASan share theirs.
                self.assertNotEqual(validation_scratch(operation, 'release', False, 'swift-tailscale'),
                                    validation_scratch(operation, 'release', False, 'swift-tailscale-example'))
                self.assertEqual(validation_scratch(operation, 'debug', False, 'swift-tailscale'),
                                 validation_scratch(operation, 'debug', False, 'swift-tailscale-example'))
            self.assertEqual(validation_scratch('test', 'debug', True, 'swift-tailscale'),
                             validation_scratch('test', 'debug', True, 'swift-tailscale-example'))
            # The runner's own commands use the shared helper.
            self.assertEqual(runner.command(['test', '--sanitize', 'address'])[3],
                             str(validation_scratch('test', 'debug', True, 'swift-tailscale')))

    def test_shared_scratches_follow_the_reviewed_pins(self):
        from validation_cache import validation_scratch
        shared = [('build', 'debug', False), ('test', 'debug', False), ('test', 'debug', True)]
        with patch('validation_cache.compiler_key', return_value='compiler-a'):
            with patch('validation_cache.pins_key', return_value='pins-a'):
                before = [validation_scratch(*use, 'swift-tailscale') for use in shared]
                release = validation_scratch('test', 'release', False, 'swift-tailscale')
                # Ownership probes and the interop harness find the runner's products by profile.
                self.assertEqual(before[0], cache_path('packages', 'build'))
                self.assertEqual(before[2], cache_path('packages', 'asan'))
            with patch('validation_cache.pins_key', return_value='pins-b'):
                for use, path in zip(shared, before):
                    self.assertNotEqual(validation_scratch(*use, 'swift-tailscale'), path)
                self.assertEqual(validation_scratch('test', 'release', False, 'swift-tailscale'), release)

    def test_pins_key_tracks_resolved_versions_only(self):
        with tempfile.TemporaryDirectory() as directory:
            lockfile = Path(directory) / 'Package.resolved'
            nio = {'identity': 'swift-nio', 'state': {'revision': 'a', 'version': '2.0.0'}}
            log = {'identity': 'swift-log', 'state': {'revision': 'b', 'version': '1.0.0'}}

            def key(pins, origin='origin'):
                lockfile.write_text(json.dumps({'version': 3, 'originHash': origin, 'pins': pins}))
                return pins_key(lockfile)

            original = key([nio, log])
            self.assertEqual(original, key([log, nio], origin='edited manifest'))
            self.assertNotEqual(original, key([{**nio, 'state': {'revision': 'c', 'version': '2.0.0'}}, log]))
            self.assertNotEqual(original, key([nio]))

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
            provider = {'identity': 'swift-serialization', 'state': {'revision': 'b'}}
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
