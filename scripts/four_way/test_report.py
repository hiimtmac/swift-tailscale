import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from report import ratio, label, failure_evidence, group_key, render


class ComparisonTests(unittest.TestCase):
    def test_recovery_reference_cannot_supply_a_headline_ratio(self):
        good={'status':'passed','observed_path':'direct','throughput_mib_s':10}
        fixed=dict(good,spec={'reference_profile':'recovery'})
        self.assertEqual(ratio([fixed],[good]),'recovery reference: no headline ratio')

    def test_profile_recorder_cannot_supply_a_headline_ratio(self):
        good={'status':'passed','observed_path':'direct','throughput_mib_s':10}
        profiled=dict(good,spec={'profile_recorder':True})
        self.assertEqual(ratio([profiled],[good]),'profile-recorder diagnostic: no headline ratio')

    def test_report_rejects_recovery_or_impaired_cases(self):
        for spec in [{'reference_profile':'recovery'},{'loss_percent':1},{'reorder_percent':25},{'relay_diagnostics':True},{'profile_recorder':True}]:
            with self.subTest(spec=spec), tempfile.TemporaryDirectory() as directory:
                capture=Path(directory)
                (capture/'results.json').write_text(json.dumps([{'spec':spec}]))
                with self.assertRaisesRegex(ValueError,'headline'):
                    render([capture])

    def test_recovery_capture_metadata_cannot_be_mixed_with_old_specs(self):
        with tempfile.TemporaryDirectory() as directory:
            capture=Path(directory)
            (capture/'provenance.json').write_text(json.dumps({'reference_profile':'recovery'}))
            (capture/'results.json').write_text('[]')
            with self.assertRaisesRegex(ValueError,'headline'):
                render([capture])

    def test_large_filter_and_default_workloads_cannot_be_pooled(self):
        spec={'scenario':'direct','role':'send','connections':1,'bytes':67108864,'warmup_bytes':262144}
        normal=group_key(spec)
        large=group_key(dict(spec,filter_rules=1024))
        self.assertNotEqual(normal,large)
        self.assertNotEqual(label(normal),label(large))
        self.assertEqual(normal,group_key(dict(spec,filter_rules=0)))

    def test_invalid_filter_counts_fail_before_launch(self):
        runner=Path(__file__).resolve().parents[2] / 'scripts/benchmarks/benchmark-four-way.py'
        for count in ['-1','1','1025']:
            result=subprocess.run([sys.executable,str(runner),'--filter-rules',count],capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertIn('--filter-rules requires',result.stderr)

    def test_churn_opening_strategies_prevent_concurrency_ratio(self):
        sample={'status':'passed','observed_path':'relay','throughput_mib_s':10,
                'spec':{'workload':'churn','connections':8}}
        self.assertEqual(ratio([sample],[sample]),'opening strategies differ')

    def test_capacity_and_bulk_labels_do_not_collide(self):
        self.assertNotEqual(label(('direct','send',1,4194304,262144,'bulk')),
                            label(('direct','send',1,67108864,262144,'bulk')))

    def test_failed_attempts_prevent_survivor_ratio(self):
        good={'status':'passed','observed_path':'direct','throughput_mib_s':10}
        self.assertEqual(ratio([good,{'status':'failed'}],[good]),'unavailable')

    def test_equal_mixed_path_sets_are_still_incomparable(self):
        mixed=[{'status':'passed','observed_path':path,'throughput_mib_s':10} for path in ['direct','relay']]
        self.assertEqual(ratio(mixed,mixed),'different or mixed paths')

    def test_nio_configurations_cannot_be_pooled(self):
        spec={'scenario':'direct','role':'send','connections':1,'bytes':67108864,'warmup_bytes':262144}
        keys=[group_key(dict(spec,nio_event_loops=n)) for n in [None,1,2,4]]
        self.assertEqual(len(set(keys)),4)
        self.assertEqual(len({label(key) for key in keys}),4)

    def test_explicit_throughput_denominator(self):
        good={'status':'passed','observed_path':'relay','throughput_mib_s':10}
        self.assertEqual(ratio([dict(good,throughput_mib_s=5)],[good]),'0.500×')

    def test_application_chunk_sizes_cannot_be_pooled(self):
        spec={'scenario':'direct','role':'send','connections':1,'bytes':67108864,'warmup_bytes':262144}
        keys=[group_key(dict(spec,chunk=n)) for n in [16384,65536,262144]]
        self.assertEqual(len(set(keys)),3)
        self.assertEqual(len({label(key) for key in keys}),3)
        # Older captures omitted this field and always used 16 KiB.
        self.assertEqual(group_key(spec),keys[0])

    def test_invalid_chunk_sizes_fail_before_build_or_fixture_launch(self):
        runner=Path(__file__).resolve().parents[2] / 'scripts/benchmarks/benchmark-four-way.py'
        for size in ['0','-1','1048577']:
            result=subprocess.run([sys.executable,str(runner),'--chunk-bytes',size],capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertIn('--chunk-bytes must be between',result.stderr)


class FailureEvidenceTests(unittest.TestCase):
    def evidence(self, error, completed=False):
        with tempfile.TemporaryDirectory() as directory:
            capture=Path(directory)
            spec={'scenario':'direct','role':'send','connections':1,'sample':0,'candidate':'rust','workload':'bulk'}
            (capture/'results.json').write_text(json.dumps([{'status':'failed','spec':spec,'error':error}]))
            sample=capture/'direct-send-c1-0-rust'
            for role in ['candidate','peer']:
                driver=sample/role;driver.mkdir(parents=True)
                for name in ['ready.json','warm.json','connection-0.json']:
                    (driver/name).write_text('{}')
                if completed:
                    (driver/'result.json').write_text(json.dumps({'bytes':4194304,'verified':True}))
            failures=failure_evidence([capture])
            self.assertEqual(len(failures),1)
            self.assertEqual(failures[0]['runner_error'],error)
            return failures[0]

    def test_completed_payload_can_fail_path_verification(self):
        for error in ['kernel did not observe the declared direct payload',
                      'forwarded UDP during forced-DERP payload']:
            with self.subTest(error=error):
                failure=self.evidence(error,completed=True)
                self.assertTrue(failure['classification'].startswith('path validation:'))
                self.assertTrue(all(state['result'] for state in failure['states'].values()))
                self.assertNotIn('deadline',failure['classification'])

    def test_transfer_timeout_retains_deadline_classification(self):
        failure=self.evidence('transfer timeout')
        self.assertEqual(failure['classification'],'transfer deadline: verified receiver completion missing')
        self.assertFalse(any(state['result'] for state in failure['states'].values()))

    def test_unknown_failure_does_not_invent_a_missing_completion(self):
        failure=self.evidence('application cleanup failed',completed=True)
        self.assertEqual(failure['classification'],'unclassified runner failure; see runner_error')


if __name__=='__main__':unittest.main()
