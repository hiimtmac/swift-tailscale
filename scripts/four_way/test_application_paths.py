"""Path classification for the application-path runner, independent of runtimes."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('application_paths', Path(__file__).resolve().parents[2] / 'scripts/benchmarks/benchmark-application-paths.py')
application_paths = importlib.util.module_from_spec(spec)
spec.loader.exec_module(application_paths)


def window(udp, derp_in, derp_out):
    return {'udp-forward': {'bytes': udp, 'packets': 0}, 'derp-in': {'bytes': derp_in, 'packets': 0},
            'derp-out': {'bytes': derp_out, 'packets': 0}}


class ClassificationTests(unittest.TestCase):
    payload = 64 * 1024 * 1024

    def classify(self, udp, derp):
        return application_paths.classify(window(1000, 50, 50), window(1000 + udp, 50 + derp, 50), self.payload)['path']

    def test_direct_requires_the_payload_as_peer_udp_and_negligible_relay_bytes(self):
        self.assertEqual(self.classify(self.payload * 105 // 100, 4096), 'direct')
        self.assertEqual(self.classify(self.payload - 1, 0), 'unverified')

    def test_relay_requires_no_peer_udp(self):
        self.assertEqual(self.classify(0, self.payload * 11 // 10), 'relay')
        self.assertEqual(self.classify(1, self.payload * 11 // 10), 'mixed')
        self.assertEqual(self.classify(0, self.payload // 2), 'unverified')

    def test_a_meaningful_share_on_each_transport_is_mixed(self):
        self.assertEqual(self.classify(self.payload // 2, self.payload // 2), 'mixed')
        self.assertEqual(self.classify(self.payload, self.payload // 50), 'mixed')

    def test_background_relay_traffic_does_not_reclassify_small_batches(self):
        small = 25600
        before, after = window(0, 0, 0), window(small * 2, 30000, 30000)
        self.assertEqual(application_paths.classify(before, after, small)['path'], 'direct')
        self.assertEqual(application_paths.classify(before, window(small * 2, 70000, 0), small)['path'], 'mixed')

    def test_counter_windows_subtract_their_starting_values(self):
        result = application_paths.classify(window(10, 20, 30), window(10 + self.payload, 20, 30), self.payload)
        self.assertEqual(result, {'path': 'direct', 'udp_bytes': self.payload, 'derp_bytes': 0, 'payload_bytes': self.payload})


if __name__ == '__main__':
    unittest.main()
