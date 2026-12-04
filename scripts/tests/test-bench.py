#!/usr/bin/env python3
"""The component benchmark runner: build ordering, environments, selections and capture checks."""
import contextlib
import copy
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmarks'))
import bench  # noqa: E402
import checks  # noqa: E402
import suites  # noqa: E402


def rows(names, drop=None):
    """Synthetic Swift results with every expected metric and one sample each."""
    result = []
    for name in sorted(names):
        metrics = ['wallClock', 'mallocCountTotal'] + ([] if name == checks.PLACEHOLDER else ['mallocBytesCount'])
        result.append((name, [{'metric': {metric: {}}, 'statistics': {'histogram': {'_totalCount': 1}}}
                              for metric in metrics if metric != drop]))
    return result


class Recorder(bench.Run):
    """A run whose processes are recorded; `fail` names a product whose build fails."""

    def __init__(self, fail=None):
        super().__init__('test-capture')
        self.calls, self.fail = [], fail

    def call(self, command, *, env=None, output=None, append=False, capture=False):
        command = [str(part) for part in command]
        self.calls.append((command, env or {}))
        if self.fail and f'--product {self.fail}' in ' '.join(command):
            raise subprocess.CalledProcessError(1, command)
        return '/tools with spaces\n' if capture else None


class RunnerTests(unittest.TestCase):
    def test_tools_build_serially_before_the_first_measurement(self):
        for jobs, flag in [('1', '--jobs 1 '), ('', '')]:
            with self.subTest(jobs=jobs), mock.patch.dict(os.environ, {'SWIFT_TAILSCALE_JOBS': jobs}):
                run = Recorder()
                run.capture('^x$')
                builds = [' '.join(command[1:]) for command, _ in run.calls[:3]]
                self.assertEqual(builds, [f'scripts/benchmark-swift.py build {flag}-c release --product {product}'
                                          for product in bench.TOOLS])
                self.assertEqual(run.calls[-1][0][0], '/tools with spaces/BenchmarkTool')

    def test_a_failed_tool_build_stops_before_later_tools_or_measurement(self):
        for index, product in enumerate(bench.TOOLS, 1):
            with self.subTest(product=product):
                run = Recorder(fail=product)
                with self.assertRaises(subprocess.CalledProcessError):
                    run.capture('^x$')
                self.assertEqual(len(run.calls), index)

    def test_builds_after_timing_starts_are_rejected(self):
        run = Recorder()
        run.capture('^x$')
        for build in (lambda: run.cargo_build('bench', '--no-run'), lambda: run.script('x.py'),
                      lambda: run.build(['rustc']), lambda: run.cargo_executable('build', 'example', 'x')):
            with self.assertRaises(RuntimeError):
                build()

    def test_allocation_loader_is_platform_specific_and_only_for_measurement(self):
        for platform, variable, library in [('linux', 'LD_PRELOAD', 'libMallocInterposerSwift.so'),
                                            ('darwin', 'DYLD_INSERT_LIBRARIES', 'libMallocInterposerSwift.dylib')]:
            with self.subTest(platform=platform), mock.patch.object(sys, 'platform', platform):
                run = Recorder()
                run.capture('^x$')
                self.assertTrue(all(not env for _, env in run.calls[:-1]))
                self.assertEqual(run.calls[-1][1], {variable: f'/tools with spaces/{library}'})

    @mock.patch.dict(os.environ, {'SWIFT_TAILSCALE_JOBS': '1'})
    def test_every_suite_builds_everything_before_its_first_measurement(self):
        for name, suite in sorted(suites.SUITES.items()):
            with self.subTest(suite=name):
                output = io.StringIO()
                run = bench.Run(f'dry-{name}', dry_run=True)
                with contextlib.redirect_stdout(output):
                    suite.function(run)
                lines = output.getvalue().splitlines()
                first = next(index for index, line in enumerate(lines) if '--baseline-operation update' in line)
                self.assertFalse(any(re.search(r'cargo (build|test)|build-reference|rustc |--no-run', line)
                                     for line in lines[first:]), name)
                self.assertTrue(all('--jobs 1' in line for line in lines if line.startswith('+ cargo')), name)

    def test_missing_guard_baselines_are_unavailable_not_passing(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(bench, 'CAPTURES', Path(directory)), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(bench.guard('absent', 'candidate'), bench.MISSING)
        self.assertIn('unavailable', errors.getvalue())


class SelectionTests(unittest.TestCase):
    def test_cumulative_wire_selections_exclude_tcp_options_and_future_workloads(self):
        for family, count in zip(('icmp', 'checksum', 'packet-builders'), (21, 30, 37)):
            with self.subTest(family=family):
                expected = suites.wire_workloads(family)
                self.assertEqual(len(expected), count)
                registered = suites.wire_workloads('packet-builders') | {
                    'tcp.options.parse', 'tcp.options.write', 'tcp.future', 'checksum.future',
                    'builder.future', 'ipv4.validate.extra', 'other.ipv4.validate'}
                selector = suites.exactly(expected)
                self.assertEqual({name for name in registered if re.search(selector, name)}, expected)

    def test_prefix_filters_select_only_their_family_and_the_placeholder(self):
        selector = suites.only('derp')
        self.assertTrue(re.search(selector, 'derp.decode64'))
        self.assertTrue(re.search(selector, checks.PLACEHOLDER))
        self.assertFalse(re.search(selector, 'derpPacket.send64'))


class CaptureCheckTests(unittest.TestCase):
    def complete(self, capture_rows, workloads):
        with mock.patch.object(checks, 'swift_rows', return_value=capture_rows), \
                contextlib.redirect_stdout(io.StringIO()):
            checks.complete('capture', workloads)

    def test_a_complete_capture_passes(self):
        workloads = suites.wire_workloads('icmp')
        self.complete(rows(workloads), workloads)

    def test_missing_duplicate_and_unexpected_workloads_are_rejected(self):
        workloads = suites.wire_workloads('icmp')
        good = rows(workloads)
        unexpected = copy.deepcopy(good)
        unexpected[0] = ('tcp.options.parse', unexpected[0][1])
        for candidate in ([], good[:-1], good + good[:1], unexpected):
            with self.subTest(size=len(candidate)), self.assertRaises(checks.CheckFailure):
                self.complete(candidate, workloads)

    def test_missing_duplicate_unexpected_and_compound_metrics_are_rejected(self):
        workloads = suites.wire_workloads('checksum')
        for change in ('missing', 'duplicate', 'unexpected', 'multiple-keys'):
            capture_rows = rows(workloads)
            metrics = capture_rows[1][1]
            if change == 'missing':
                metrics.pop()
            elif change == 'duplicate':
                metrics.append(copy.deepcopy(metrics[0]))
            elif change == 'unexpected':
                metrics[0]['metric'] = {'cpuTime': {}}
            else:
                metrics[0]['metric']['cpuTime'] = {}
            with self.subTest(change=change), self.assertRaises(checks.CheckFailure):
                self.complete(capture_rows, workloads)

    def test_empty_and_negative_sample_counts_are_rejected(self):
        workloads = suites.wire_workloads('packet-builders')
        for total in (0, -1):
            capture_rows = rows(workloads)
            capture_rows[1][1][0]['statistics']['histogram']['_totalCount'] = total
            with self.subTest(total=total), self.assertRaises(checks.CheckFailure):
                self.complete(capture_rows, workloads)


if __name__ == '__main__':
    unittest.main()
