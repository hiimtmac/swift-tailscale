#!/usr/bin/env python3
"""Check how the TSan runner finds a package's own instrumentation data, without compiling."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

spec = importlib.util.spec_from_file_location('test_tsan', Path(__file__).resolve().parents[1] / 'test-tsan.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class TSanChecksTests(unittest.TestCase):
    def test_an_undeclared_adapter_package_is_an_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            adapter = Path(temporary) / 'adapter'
            (adapter / 'scripts').mkdir(parents=True)
            (adapter / 'scripts/tsan-checks.json').write_text(json.dumps(
                {'package': [['Module', 'File.swift.o', True]], 'validation': {}}))
            (adapter / 'Validation/Other').mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'declares no TSan checks for Validation/Other'):
                runner.owned_checks(adapter / 'Validation/Other')
            self.assertEqual(runner.owned_checks(adapter), ('adapter', [('Module', 'File.swift.o', True)]))
        # The core and its own validation packages keep their checks in the runner.
        for package in [runner.ROOT, runner.ROOT / 'Validation/ProxyConsumer']:
            self.assertEqual(runner.owned_checks(package), (None, ()))


if __name__ == '__main__':
    unittest.main()
