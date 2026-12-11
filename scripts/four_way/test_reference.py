import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gvisor_reference
import build


class ReferenceIntegrityTests(unittest.TestCase):
    def test_source_tampering_and_extra_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            file=root/'sender.go';file.write_bytes(b'reviewed')
            expected={'sender.go':hashlib.sha256(b'reviewed').hexdigest()}
            gvisor_reference.verify_tree(root,expected)
            file.write_bytes(b'altered')
            with self.assertRaisesRegex(RuntimeError,'Unreviewed'):
                gvisor_reference.verify_tree(root,expected)
            file.write_bytes(b'reviewed');(root/'other.go').write_bytes(b'extra')
            with self.assertRaisesRegex(RuntimeError,'inventory'):
                gvisor_reference.verify_tree(root,expected)

    def test_recovery_patch_change_requires_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'patch').write_bytes(b'new patch')
            pin=root/'pin.json';pin.write_text(json.dumps({'patch':'patch','patch_sha256':'old'}))
            with patch.object(gvisor_reference,'ROOT',root),patch.object(gvisor_reference,'PIN',pin):
                with self.assertRaisesRegex(RuntimeError,'Unreviewed'):
                    gvisor_reference.identity()

    def test_profiles_keep_distinct_binary_and_identity_directories(self):
        try:
            upstream=build.configure('upstream')
            recovery=build.configure('recovery')
            self.assertNotEqual(upstream,recovery)
            self.assertEqual(build.configure('upstream'),upstream)
            with self.assertRaises(ValueError):build.configure('unknown')
        finally:
            build.configure('upstream')


if __name__=='__main__':unittest.main()
