"""Acceptance controls for the new measurement boundary, independent of runtimes."""
import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch
from measure import validate, balanced_order, summarize, observation_complete, publish, process_sample, candidate_environment, nio_thread_count, filter_policy


class MeasurementTests(unittest.TestCase):
    def test_large_filter_fixture_preserves_distinct_sources_and_last_grant(self):
        rules=filter_policy(1024)['acls']
        self.assertEqual(len(rules),1024)
        self.assertEqual(len({tuple(r['src']) for r in rules}),1024)
        self.assertTrue(all(r['src'][0]=='100.64.0.0/10' for r in rules))
        self.assertEqual(rules[-1]['dst'],['100.64.0.0/10:*'])
        self.assertEqual(rules[-2]['dst'],['100.64.0.0/10:1023'])
        for n in (0,1,1025):
            with self.assertRaises(ValueError):filter_policy(n)

    def test_readiness_marker_is_complete_when_published(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'start'
            import os
            replace=os.replace
            def checked_replace(source,destination):
                self.assertFalse(path.exists())
                self.assertEqual(Path(source).read_text(),'123456789')
                replace(source,destination)
            with patch('measure.os.replace',side_effect=checked_replace):
                publish(path,'123456789')
            self.assertEqual(path.read_text(),'123456789')
            self.assertEqual(list(Path(folder).iterdir()),[path])

    def test_process_exit_during_sample_has_actionable_error(self):
        with patch('measure.platform.system',return_value='Linux'), patch.object(Path,'read_text',side_effect=FileNotFoundError):
            with self.assertRaisesRegex(RuntimeError,'exited while sampling'):
                process_sample(123)

    def test_nio_override_is_explicit_and_does_not_mutate_support_environment(self):
        original={'PATH':'/bin','NIO_SINGLETON_GROUP_LOOP_COUNT':'9'}
        candidate=candidate_environment(original,'swift-tailscale',2)
        self.assertEqual(candidate['NIO_SINGLETON_GROUP_LOOP_COUNT'],'2')
        self.assertEqual(original['NIO_SINGLETON_GROUP_LOOP_COUNT'],'9')
        self.assertNotIn('NIO_SINGLETON_GROUP_LOOP_COUNT',candidate_environment(original,'go'))
        self.assertNotIn('NIO_SINGLETON_GROUP_LOOP_COUNT',candidate_environment(original,'swift-tailscale'))
        with self.assertRaises(ValueError):candidate_environment(original,'go',2)
        with self.assertRaises(ValueError):candidate_environment(original,'swift-tailscale',0)

    def test_nio_thread_observation_does_not_count_swift_workers(self):
        self.assertEqual(nio_thread_count(['swift-tailscale','DispatchWorker','NIO-SGLTN-1-#1','NIO-SGLTN-1-#2']),2)

    def sample(self):
        return {'bytes': 4096, 'elapsed_ns': 1000, 'payload_elapsed_ns': 800}

    def paths(self):
        return [{'path':'direct','rx':10,'tx':20}, {'path':'direct','rx':5000,'tx':5000}]

    def test_receiver_completion_is_required(self):
        validate(self.sample(), self.sample(), self.paths(), 'direct', 4096)
        with self.assertRaises(ValueError):
            validate(self.sample(), {'bytes':4095,'elapsed_ns':1000}, self.paths(), 'direct', 4096)

    def test_empty_and_unobserved_work_is_rejected(self):
        for paths in [[], [self.paths()[0]], [self.paths()[0]]*2]:
            with self.assertRaises(ValueError):
                validate(self.sample(), self.sample(), paths, 'direct', 4096)
        with self.assertRaises(ValueError):
            validate({'bytes':0,'elapsed_ns':0}, self.sample(), self.paths(), 'direct', 0)

    def test_changed_or_wrong_paths_cannot_be_ratios(self):
        for paths in [[self.paths()[0], dict(self.paths()[1],path='relay')], self.paths()]:
            with self.assertRaises(ValueError):
                validate(self.sample(), self.sample(), paths, 'relay', 4096)

    def test_balanced_candidate_position(self):
        names=['swift-tailscale','go','rust','kit']
        orders=[balanced_order(names,n) for n in range(4)]
        for i in range(4):self.assertEqual(set(row[i] for row in orders),set(names))

    def test_late_warmup_counters_are_not_payload_evidence(self):
        initial={'time_ns':10,'rx':0,'tx':0}
        early=[{'time_ns':20,'rx':10000,'tx':100}]
        self.assertFalse(observation_complete(early,initial,30,4096,'send'))
        late=[dict(early[0],time_ns=40)]
        self.assertTrue(observation_complete(late,initial,30,4096,'send'))
        self.assertFalse(observation_complete(late,initial,30,4096,'receive'))

    def test_summary_retains_spread_and_rejects_empty(self):
        self.assertEqual(summarize([1,2,3,4])['median'],2.5)
        self.assertEqual(summarize([1,2,3,4])['max'],4)
        with self.assertRaises(ValueError):summarize([])


if __name__=='__main__':unittest.main()
