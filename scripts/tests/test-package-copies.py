#!/usr/bin/env python3
"""Protect the development package manifest copies and their symlinks."""
import importlib.util
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'package_copies', Path(__file__).resolve().parents[1] / 'checks/check-package-copies.py')
copies = importlib.util.module_from_spec(spec)
spec.loader.exec_module(copies)

ROOT_MANIFEST = '// swift-tools-version: 6.4\nlet package = Package(name: "root")\n'


def child(body, appended='\n// MARK: - Child\npackage.targets += []\n'):
    return f'// swift-tools-version: 6.4\n{copies.BEGIN}{body}{copies.END}{appended}'


class PackageCopyTests(unittest.TestCase):
    def test_fixture_drift_fails_and_explicit_refresh_restores_the_canonical_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core = root / copies.CORE
            core.mkdir()
            (core / 'Package.swift').write_text(ROOT_MANIFEST)
            source = core / 'Tests/DERPTests/Fixtures/TLSFixtures.swift'
            copied = core / 'Tests/TailscaleTestSupport/TLSFixtures.swift'
            source.parent.mkdir(parents=True)
            copied.parent.mkdir(parents=True)
            source.write_text('enum TLSFixtures {\n\tstatic let ca = "canonical"\n}\n')
            copied.write_text('public enum TLSFixtures {\n\tpublic static let ca = "drifted"\n}\n')
            authority = core / 'Tests/TailscaleHTTPSTests/FixtureAuthority.swift'
            shared_authority = core / 'Tests/TailscaleTestSupport/FixtureAuthority.swift'
            authority.parent.mkdir(parents=True)
            authority.write_text('@_spi(AdapterSupport) @testable import TailscaleHTTPS\nlet body = 1\n')
            shared_authority.write_text('@_spi(AdapterSupport) import TailscaleHTTPS\nlet body = 1\n')
            errors = io.StringIO()
            with patch.object(copies, 'ROOT', root), patch.object(copies, 'COPIES', {}), \
                    patch('sys.argv', ['check-package-copies.py']), contextlib.redirect_stderr(errors):
                self.assertEqual(copies.main(), 1)
            self.assertIn('differs from swift-tailscale/Tests/DERPTests/Fixtures/TLSFixtures.swift', errors.getvalue())
            self.assertNotIn('FixtureAuthority.swift', errors.getvalue())
            with patch.object(copies, 'ROOT', root), patch.object(copies, 'COPIES', {}), \
                    patch('sys.argv', ['check-package-copies.py', '--write']), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(copies.main(), 0)
            # The shared module's copy is the canonical body with public access.
            self.assertEqual(copied.read_text(), 'public enum TLSFixtures {\n\tpublic static let ca = "canonical"\n}\n')
            shared_authority.write_text('@_spi(AdapterSupport) import TailscaleHTTPS\nlet body = 2\n')
            errors = io.StringIO()
            with patch.object(copies, 'ROOT', root), patch.object(copies, 'COPIES', {}), \
                    patch('sys.argv', ['check-package-copies.py']), contextlib.redirect_stderr(errors):
                self.assertEqual(copies.main(), 1)
            self.assertIn('FixtureAuthority.swift', errors.getvalue())
            with patch.object(copies, 'ROOT', root), patch.object(copies, 'COPIES', {}), \
                    patch('sys.argv', ['check-package-copies.py', '--write']), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(copies.main(), 0)
            self.assertEqual(shared_authority.read_text(),
                             '@_spi(AdapterSupport) import TailscaleHTTPS\nlet body = 1\n')

    def test_refresh_replaces_only_the_copied_region(self):
        stale = child('let package = Package(name: "old")\n')
        refreshed = copies.expected(ROOT_MANIFEST, stale)
        self.assertEqual(refreshed, child('let package = Package(name: "root")\n'))
        self.assertTrue(refreshed.endswith('package.targets += []\n'))
        self.assertEqual(copies.expected(ROOT_MANIFEST, refreshed), refreshed)

    def test_missing_markers_and_tools_version_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'markers'):
            copies.expected(ROOT_MANIFEST, '// swift-tools-version: 6.4\n')
        with self.assertRaisesRegex(ValueError, 'tools version'):
            copies.expected('let package = Package()\n', child(''))

    def test_links_must_point_back_to_the_root_trees(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / copies.CORE / 'Validation' / 'Interop'
            directory.mkdir(parents=True)
            (directory / 'Sources').symlink_to('../../Sources')
            (directory / 'Tests').symlink_to('../Tests')
            with patch.object(copies, 'ROOT', root):
                problems = copies.check_links(directory)
            self.assertEqual(problems, ['swift-tailscale/Validation/Interop/Tests must be a symlink to ../../Tests'])


if __name__ == '__main__':
    unittest.main()
