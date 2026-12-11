#!/usr/bin/env python3
"""The ownership probe runner accepts only the expected compiler outcomes."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('ownership', ROOT / 'scripts/checks/check-ownership.py')
ownership = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ownership)


class OwnershipRunnerTests(unittest.TestCase):
    def run_area(self, probes, outcomes):
        """Run a standalone-free area over `probes` with swiftc results from `outcomes[name]`."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'probes/area').mkdir(parents=True)
            for name, text in probes.items():
                (root / 'probes/area' / name).write_text(text)

            def fake(command, **_):
                if command[0] != 'swiftc':
                    return subprocess.CompletedProcess(command, 0, '/bin\n')
                status, output = outcomes[Path(command[-1]).name]
                return subprocess.CompletedProcess(command, status, output)
            area = ownership.Area('summary', modes=('Onone', 'O'))
            with mock.patch.object(ownership, 'PROBES', root / 'probes'), \
                    mock.patch.object(ownership, 'OUTPUT', root / 'out'), \
                    mock.patch.dict(ownership.AREAS, {'area': area}, clear=True), \
                    mock.patch.object(ownership.subprocess, 'run', side_effect=fake), \
                    contextlib.redirect_stdout(io.StringIO()):
                ownership.check('area')

    def test_expected_outcomes_pass(self):
        self.run_area({'Valid.swift': 'ok', 'Copy.swift': '// expect-error: conform to .Copyable\nbad'},
                      {'Valid.swift': (0, ''), 'Copy.swift': (1, "requires that 'X' conform to 'Copyable'")})

    def test_valid_probe_must_compile(self):
        with self.assertRaisesRegex(ownership.ProbeFailure, 'must compile'):
            self.run_area({'Valid.swift': 'ok'}, {'Valid.swift': (1, 'error')})

    def test_rejected_probe_must_not_compile(self):
        with self.assertRaisesRegex(ownership.ProbeFailure, 'unexpectedly accepted'):
            self.run_area({'Copy.swift': '// expect-error: Copyable\nbad'}, {'Copy.swift': (0, '')})

    def test_rejection_needs_the_expected_diagnostic(self):
        with self.assertRaisesRegex(ownership.ProbeFailure, 'without a diagnostic'):
            self.run_area({'Copy.swift': '// expect-error: Copyable\nbad'}, {'Copy.swift': (1, 'other error')})

    def test_every_area_has_probes_and_rejections(self):
        for name, area in ownership.AREAS.items():
            with self.subTest(area=name):
                probes = ownership.probes(name, area)
                self.assertTrue(any(expected for _, expected in probes))


if __name__ == '__main__':
    unittest.main()
