#!/usr/bin/env python3
"""Check the Markdown link checker's slugs, fences and anchor handling offline."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    'check_doc_links', Path(__file__).resolve().parents[1] / 'checks/check-doc-links.py')
links = importlib.util.module_from_spec(spec)
spec.loader.exec_module(links)


class DocLinkTests(unittest.TestCase):
    def test_standalone_checkout_rejects_an_existing_sibling_link(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'package'
            package.mkdir()
            (package.parent / 'plan.md').write_text('# Plan\n')
            source = package / 'README.md'
            source.write_text('[plan](../plan.md)\n')
            self.assertEqual(links.check([source], package), ['outside checkout  README.md: ../plan.md'])

    def test_github_slugs(self):
        self.assertEqual(links.slug('D12 — First direct path (2026-11-03)'), 'd12--first-direct-path-2026-11-03')
        self.assertEqual(links.slug('LAST_ACK window correction'), 'last_ack-window-correction')
        self.assertEqual(links.slug('`STUN` **receive** policy'), 'stun-receive-policy')

    def test_missing_targets_and_anchors_outside_fences(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'target.md').write_text('# Present\n\n```\n# Fenced\n```\n')
            (root / 'source.md').write_text(
                '[ok](target.md#present) [fenced](target.md#fenced) [gone](absent.md) `[code](absent.md)`\n'
                '```\n[inside](absent.md)\n```\n')
            failures = links.check([root / 'source.md'], root)
        self.assertEqual(len(failures), 2)
        self.assertTrue(any('#fenced' in failure and 'anchor' in failure for failure in failures))
        self.assertTrue(any('absent.md' in failure and 'target' in failure for failure in failures))


if __name__ == '__main__':
    unittest.main()
