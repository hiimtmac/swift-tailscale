#!/usr/bin/env python3
"""Keep the live runtime exception distinct from a passing interop result."""
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

# The live runner's modules import their siblings and the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'interop'))

import live  # noqa: E402
import scenarios_tailnet as bridge  # noqa: E402


class CaptureTests(unittest.TestCase):
    header = bytes.fromhex('d4c3b2a1 0200 0400 00000000 00000000 ffff0000 93000000')
    # IPv4/TCP, 40000 -> 8092, seq 0xfffffffe, four payload bytes; no IP options.
    packet = bytes.fromhex('4500002c 00000000 40060000 64400001 64400002 '
                           '9c401f9c fffffffe 00000001 5010ffff 00000000 00010203')

    def record(self, when=100, path=3, packet=None):
        data = struct.pack('<HBB', path, 0, 0) + (packet or self.packet)
        return struct.pack('<IIII', 0, when, len(data), len(data)) + data

    def test_capture_boundary_and_payload(self):
        rows = list(bridge.tcp_bridge_capture.tcp_packets(io.BytesIO(self.header + self.record())))
        self.assertEqual(rows, [dict(us=100, path=3, source=40000, destination=8092,
                                    sequence=0xFFFFFFFE, ack=1, length=4, window=65535)])

    def test_truncated_headers_packets_and_wrong_link_type_fail(self):
        full = self.header + self.record()
        for data in [full[:10], full[:30], full[:-1], full[:20] + bytes(4) + full[24:]]:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                list(bridge.tcp_bridge_capture.tcp_packets(io.BytesIO(data)))

    def test_disco_is_not_misclassified_as_tcp(self):
        self.assertEqual(list(bridge.tcp_bridge_capture.tcp_packets(
            io.BytesIO(self.header + self.record(path=254)))), [])

    def test_record_bounds_are_checked_before_reading_payload(self):
        for microseconds, length in [(0, 1_048_577), (1_000_000, 48)]:
            with self.subTest(microseconds=microseconds, length=length), self.assertRaisesRegex(
                    ValueError, 'invalid capture record bounds'):
                list(bridge.tcp_bridge_capture.tcp_packets(io.BytesIO(
                    self.header + struct.pack('<IIII', 0, microseconds, length, length))))

    def test_retransmission_spans_sequence_wrap(self):
        retransmit = self.packet[:24] + bytes(4) + self.packet[28:]
        capture = self.header + self.record() + self.record(200100, packet=retransmit)
        result = {'echo_windows': [dict(local_address='100.64.0.1:40000', start_ns=0,
                                       end_ns=201000000, iteration_ns=[201000000], mode='raw', sample=0)]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.pcap'
            path.write_bytes(capture)
            report = bridge.tcp_bridge_capture.summarize(path, result)
        stall = report['windows'][0]['stalls'][0]
        self.assertTrue(stall['outbound_retransmission'])
        self.assertEqual(stall['packet_silence_ms'], 200)

    def test_http_summary_excludes_synthesized_and_other_connection_payloads(self):
        packet = dict(us=100, path=1, source=8091, destination=40000, length=1204)
        rows = [packet, dict(packet, us=200, length=500), dict(packet, path=3),
                dict(packet, source=8092), dict(packet, us=301)]
        window = dict(start_ns=50000, end_ns=300000, sample=0, slow=False, bytes=1800)
        summary = bridge.tcp_bridge_capture.summarize_http(rows, [window])[0]
        self.assertEqual(summary['response_packets'], 2)
        self.assertEqual(summary['captured_payload_bytes'], 1704)
        self.assertEqual(summary['observed_payload_shortfall_bytes'], 96)
        self.assertEqual(summary['max_payload_gap_ms'], .1)
        self.assertEqual(summary['first_payload_delay_ms'], .05)
        with self.assertRaisesRegex(ValueError, 'lacks decrypted'):
            bridge.tcp_bridge_capture.summarize_http([], [window])


class ContinuationSkipTests(unittest.TestCase):
    report = ('Test integration() skipped: "swiftlang/swift#93179: live relay continuation-runtime exception"\n'
              'Test run with 1 test in 1 suite passed')

    def test_only_relay_accepts_the_specific_exception(self):
        self.assertTrue(bridge.continuation_skip(self.report, 'relay'))
        self.assertFalse(bridge.continuation_skip(self.report, 'direct'))

    def test_empty_unknown_or_multiple_selection_is_not_a_pass(self):
        for report in ['', 'with 1 test skipped', self.report.replace('with 1 test ', 'with 2 tests ')]:
            with self.subTest(report=report):
                self.assertFalse(bridge.continuation_skip(report, 'relay'))

    def test_failure_or_sanitizer_warning_is_not_hidden(self):
        for suffix in ['\n✘ Unexpected failure', '\nWARNING: ThreadSanitizer: data race']:
            self.assertFalse(bridge.continuation_skip(self.report + suffix, 'relay'))


class DiagnosticControlTests(unittest.TestCase):
    def test_bridge_pass_distinguishes_subscenario_from_definition_skips(self):
        report = 'Shared HTTP clients skipped: recorded exception\nTest run with 1 test in 1 suite passed'
        self.assertTrue(bridge.bridge_test_passed(report))
        for invalid in ['', report.replace('with 1 test ', 'with 2 tests '),
                        'Test integration() skipped\n' + report,
                        report + '\nWARNING: ThreadSanitizer: data race', report + '\n✘ failure']:
            self.assertFalse(bridge.bridge_test_passed(invalid))

    def test_http_subscenario_exception_requires_exact_unaccepted_marker(self):
        reason = 'Linux arm64 Swift 6.4.1-6.4.3 proxy Mutex TSan report'
        marker = {'status': 'skipped', 'accepted': False, 'reason': reason}
        report = 'Shared HTTP clients skipped: ' + reason
        self.assertTrue(bridge.http_composition_skip(marker, report))
        for invalid in [{}, dict(marker, accepted=True), dict(marker, reason='other finding'),
                        dict(marker, shared_clients=True)]:
            self.assertFalse(bridge.http_composition_skip(invalid, report))
        for invalid in ['', report + '\nWARNING: ThreadSanitizer: data race', report + '\n✘ failure']:
            self.assertFalse(bridge.http_composition_skip(marker, invalid))

    def test_grpc_exception_rejects_unrelated_skips_and_sanitizer_failures(self):
        report = ('Independent gRPC clients share a running node and event-loop group skipped: '
                  'gRPC provider state TSan reports on Linux arm64 Swift 6.4.1-6.4.3\n'
                  'Test run with 1 test in 1 suite passed')
        self.assertTrue(bridge.grpc_provider_skip(report))
        for invalid in [report + 'WARNING: ThreadSanitizer', report + '✘ failure',
                        report.replace('with 1 test ', 'with 2 tests '),
                        report.replace('gRPC provider state TSan reports', 'unexpected runtime skip')]:
            self.assertFalse(bridge.grpc_provider_skip(invalid))

    def test_http_diagnostics_require_bounded_samples_and_http_mode(self):
        for arguments in [['--http-samples', '0'], ['--http-samples', '257'],
                          ['--http-samples', '10'], ['--http-fast-only'], ['--perf'],
                          ['--application', '--trace'], ['--application', '--http-performance'],
                          ['--grpc-runner', 'not-selected-without-application']]:
            with self.subTest(arguments=arguments), mock.patch.object(sys, 'stderr', io.StringIO()), \
                    self.assertRaises(SystemExit) as failure:
                live.main(['run', 'tcp-bridge', *arguments])
            self.assertEqual(failure.exception.code, 2)

    def test_profiler_cleanup_preserves_the_initiating_process_failure(self):
        process = mock.Mock(pid=42, returncode=7)
        process.poll.return_value = 7
        profiler = mock.Mock()
        profiler.wait.side_effect = subprocess.TimeoutExpired('perf', 20)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(subprocess, 'Popen', side_effect=[process, profiler]), \
                self.assertRaises(subprocess.CalledProcessError) as failure:
            bridge.run_observed(['fixture'], {'SWIFT_TAILSCALE_BRIDGE_PROFILE': '1'}, io.StringIO(), Path(directory) / 'process.json')
        self.assertEqual(failure.exception.returncode, 7)
        self.assertIn('Profiler cleanup also failed', failure.exception.__notes__[0])


if __name__ == '__main__':
    unittest.main()
