#!/usr/bin/env python3
"""Parse and summarize tcp-bridge packet captures, without running the scenario."""
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

# The capture parser is a shared module in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import tcp_bridge_capture  # noqa: E402


class CaptureTests(unittest.TestCase):
    header = bytes.fromhex('d4c3b2a1 0200 0400 00000000 00000000 ffff0000 93000000')
    # IPv4/TCP, 40000 -> 8092, seq 0xfffffffe, four payload bytes; no IP options.
    packet = bytes.fromhex('4500002c 00000000 40060000 64400001 64400002 '
                           '9c401f9c fffffffe 00000001 5010ffff 00000000 00010203')

    def record(self, when=100, path=3, packet=None):
        data = struct.pack('<HBB', path, 0, 0) + (packet or self.packet)
        return struct.pack('<IIII', 0, when, len(data), len(data)) + data

    def test_capture_boundary_and_payload(self):
        rows = list(tcp_bridge_capture.tcp_packets(io.BytesIO(self.header + self.record())))
        self.assertEqual(rows, [dict(us=100, path=3, source=40000, destination=8092,
                                    sequence=0xFFFFFFFE, ack=1, length=4, window=65535)])

    def test_truncated_headers_packets_and_wrong_link_type_fail(self):
        full = self.header + self.record()
        for data in [full[:10], full[:30], full[:-1], full[:20] + bytes(4) + full[24:]]:
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                list(tcp_bridge_capture.tcp_packets(io.BytesIO(data)))

    def test_disco_is_not_misclassified_as_tcp(self):
        self.assertEqual(list(tcp_bridge_capture.tcp_packets(
            io.BytesIO(self.header + self.record(path=254)))), [])

    def test_record_bounds_are_checked_before_reading_payload(self):
        for microseconds, length in [(0, 1_048_577), (1_000_000, 48)]:
            with self.subTest(microseconds=microseconds, length=length), self.assertRaisesRegex(
                    ValueError, 'invalid capture record bounds'):
                list(tcp_bridge_capture.tcp_packets(io.BytesIO(
                    self.header + struct.pack('<IIII', 0, microseconds, length, length))))

    def test_retransmission_spans_sequence_wrap(self):
        retransmit = self.packet[:24] + bytes(4) + self.packet[28:]
        capture = self.header + self.record() + self.record(200100, packet=retransmit)
        result = {'echo_windows': [dict(local_address='100.64.0.1:40000', start_ns=0,
                                       end_ns=201000000, iteration_ns=[201000000], mode='raw', sample=0)]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.pcap'
            path.write_bytes(capture)
            report = tcp_bridge_capture.summarize(path, result)
        stall = report['windows'][0]['stalls'][0]
        self.assertTrue(stall['outbound_retransmission'])
        self.assertEqual(stall['packet_silence_ms'], 200)

    def test_http_summary_excludes_synthesized_and_other_connection_payloads(self):
        packet = dict(us=100, path=1, source=8091, destination=40000, length=1204)
        rows = [packet, dict(packet, us=200, length=500), dict(packet, path=3),
                dict(packet, source=8092), dict(packet, us=301)]
        window = dict(start_ns=50000, end_ns=300000, sample=0, slow=False, bytes=1800)
        summary = tcp_bridge_capture.summarize_http(rows, [window])[0]
        self.assertEqual(summary['response_packets'], 2)
        self.assertEqual(summary['captured_payload_bytes'], 1704)
        self.assertEqual(summary['observed_payload_shortfall_bytes'], 96)
        self.assertEqual(summary['max_payload_gap_ms'], .1)
        self.assertEqual(summary['first_payload_delay_ms'], .05)
        with self.assertRaisesRegex(ValueError, 'lacks decrypted'):
            tcp_bridge_capture.summarize_http([], [window])


if __name__ == '__main__':
    unittest.main()
