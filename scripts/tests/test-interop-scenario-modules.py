#!/usr/bin/env python3
"""Scenarios defined outside the core register through SWIFT_TAILSCALE_INTEROP_SCENARIOS."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INTEROP = Path(__file__).resolve().parents[1] / 'interop'
sys.path.insert(0, str(INTEROP))

import harness  # noqa: E402
import live  # noqa: E402

MODULE = '''
from harness import callback, scenario


@scenario('{name}', 'An external scenario', replaces='-')
def run(run):
    print('ran {name}')


@callback('{name}')
def fixture(path, port):
    print('callback {name}', path.name, port)
'''


class ScenarioModuleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def module(self, stem, name):
        path = Path(self.directory.name) / f'{stem}.py'
        path.write_text(MODULE.format(name=name))
        return path

    def test_listed_modules_register_once(self):
        first, second = self.module('external_one', 'external-one'), self.module('external_two', 'external-two')
        self.addCleanup(self.forget, ['external_one', 'external_two'], ['external-one', 'external-two'])
        value = os.pathsep.join(map(str, [first, second, first]))
        live.load_scenario_modules(value)
        live.load_scenario_modules(value)
        self.assertIn('external-one', harness.SCENARIOS)
        self.assertIn('external-two', harness.CALLBACKS)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(live.main(['run', 'external-one']), 0)
        self.assertIn('ran external-one', output.getvalue())

    def test_fixture_callback_reloads_the_modules_from_the_environment(self):
        path = self.module('external_callback', 'external-callback')
        env = dict(os.environ, **{live.SCENARIO_MODULES: str(path), harness.CALLBACK: 'external-callback'})
        result = subprocess.run([sys.executable, str(INTEROP / 'live.py'), '--fixture', self.directory.name,
                                 '--control-port', '7'], env=env, capture_output=True, text=True, check=True)
        self.assertIn(f'callback external-callback {Path(self.directory.name).name} 7', result.stdout)

    def test_missing_or_conflicting_modules_fail(self):
        with self.assertRaises(SystemExit):
            live.load_scenario_modules(str(Path(self.directory.name) / 'missing.py'))
        with self.assertRaises(SystemExit):
            live.load_scenario_modules(str(self.module('harness', 'external-conflict')))
        self.assertNotIn('external-conflict', harness.SCENARIOS)

    @staticmethod
    def forget(stems, names):
        for stem in stems:
            sys.modules.pop(stem, None)
        for name in names:
            harness.SCENARIOS.pop(name, None)
            harness.CALLBACKS.pop(name, None)


if __name__ == '__main__':
    unittest.main()
