#!/usr/bin/env python3
"""Protect the benchmark package selection and the reviewed adapter pins."""
import sys
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


spec = importlib.util.spec_from_file_location('benchmark_swift', Path(__file__).resolve().parents[1] / 'benchmark-swift.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
import adapter_packages  # noqa: E402


class BenchmarkPinsTests(unittest.TestCase):
    def test_commands_select_benchmark_package_and_reviewed_pins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def invoke(command, *, cwd):
                self.assertEqual(cwd, root)
                calls.append(command)
                return subprocess.CompletedProcess(command, 2)

            with patch.object(runner.subprocess, 'run', side_effect=invoke):
                self.assertEqual(runner.run(['build', '--jobs', '1'], root), 2)
                self.assertEqual(runner.run(['package', 'show-dependencies'], root), 2)
            build, package = calls
            self.assertEqual(build[:5], ['swift', 'build', '--package-path', str(root / 'Benchmarks'),
                                         '--force-resolved-versions'])
            self.assertEqual(build[-2:], ['--product', 'Benchmarks'])
            self.assertEqual(package[-1], 'show-dependencies')
            # The benchmark package owns no traits; the root lockfile is never rewritten.
            self.assertNotIn('--traits', build)
            self.assertFalse((root / 'Package.resolved').exists())
            with self.assertRaisesRegex(ValueError, 'Expected swift build'):
                runner.run(['test'], root)

    def test_executable_rename_retains_baseline_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with self.assertRaisesRegex(ValueError, 'Missing benchmark executable'):
                runner.baseline_alias(directory)
            (directory / 'Benchmarks').write_bytes(b'current executable')
            (directory / 'TailscaleBenchmarks').write_bytes(b'obsolete build artifact')
            runner.baseline_alias(directory)
            runner.baseline_alias(directory)
            self.assertEqual((directory / 'TailscaleBenchmarks').readlink(), Path('Benchmarks'))
            self.assertEqual((directory / 'TailscaleBenchmarks').read_bytes(), b'current executable')

    def test_adapter_pins_merge_and_restore_on_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'swift-tailscale'
            root.mkdir()
            original = b'{"version":3,"pins":[]}'
            (root / 'Package.resolved').write_bytes(original)
            for trait in ['Hummingbird', 'AsyncHTTPClient']:
                (root.parent / adapter_packages.ADAPTERS[trait]).mkdir()
                (root.parent / adapter_packages.ADAPTERS[trait] / 'Package.resolved').write_text(json.dumps({
                    'pins': [{'identity': trait, 'state': {'revision': 'reviewed'}}],
                }))
            with self.assertRaisesRegex(RuntimeError, 'consumer failed'):
                with adapter_packages.reviewed_resolution(['Hummingbird', 'AsyncHTTPClient'], root):
                    pins = json.loads((root / 'Package.resolved').read_bytes())['pins']
                    self.assertEqual({pin['identity'] for pin in pins}, {'Hummingbird', 'AsyncHTTPClient'})
                    raise RuntimeError('consumer failed')
            self.assertEqual((root / 'Package.resolved').read_bytes(), original)

    def test_conflicting_shared_pin_fails_before_swift_runs(self):
        with self.assertRaisesRegex(ValueError, 'Conflicting reviewed shared pin: shared'):
            adapter_packages.merged_resolution(
                {'pins': [{'identity': 'shared', 'state': {'revision': 'new'}}]},
                {'pins': [{'identity': 'shared', 'state': {'revision': 'old'}}]},
            )


if __name__ == '__main__':
    unittest.main()
