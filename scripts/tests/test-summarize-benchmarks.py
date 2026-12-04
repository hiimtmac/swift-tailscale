#!/usr/bin/env python3
"""Regression controls for zero-heavy allocation histograms and constant values."""
import sys
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


spec = importlib.util.spec_from_file_location(
    'summary', Path(__file__).resolve().parents[2] / 'scripts/benchmarks/summarize-benchmarks.py')
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


class BenchmarkSummaryTests(unittest.TestCase):
    def measurement(self, zeros, positives, value, metric):
        # Low HDR bins represent these integer values exactly. The first case
        # below reproduces the retained Store actor-control histogram.
        histogram = {
            'counts': [zeros] + [0] * (value - 1) + [positives],
            '_totalCount': zeros + positives,
            'maxValue': value if positives else 0,
            'minNonZeroValue': value if positives else 2**64 - 1,
            'subBucketHalfCountMagnitude': 10,
            'unitMagnitude': 0,
        }
        capture = {
            'baselineName': 'regression', 'machine': {},
            'results': [{'name': 'control'}, [
                {'metric': {metric: {}}, 'statistics': {'histogram': histogram}}]],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'results.json'
            path.write_text(json.dumps(capture))
            return summary.summarize(path)['measurements']['control']

    def test_rare_allocations_do_not_replace_zero_median(self):
        for metric in ['mallocCountTotal', 'mallocBytesCount']:
            for zeros, positives, value in [(22566, 1, 1), (99, 1, 400)]:
                with self.subTest(metric=metric, value=value):
                    result = self.measurement(zeros, positives, value, metric)
                    self.assertEqual(result[metric], 0)
                    self.assertEqual(result[metric + 'Samples'], zeros + positives)

    def test_positive_majority_and_constant_controls(self):
        for zeros, positives, value, expected in [
                (1, 99, 1, 1), (0, 100, 29, 29), (100, 0, 1, 0)]:
            with self.subTest(zeros=zeros, positives=positives):
                result = self.measurement(zeros, positives, value, 'mallocCountTotal')
                self.assertEqual(result['mallocCountTotal'], expected)


if __name__ == '__main__':
    unittest.main()
