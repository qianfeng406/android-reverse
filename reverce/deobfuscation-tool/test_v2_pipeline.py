"""Exercise V2 prepare, resume, evidence identity and script fallback via its CLI."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from cli import legacy
from discover import CORE_RULES
from apply_verify import compare_observables
from v2_quality import build_quality


ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / 'tests/fixtures/lesson_score'
MODULE = 'libflatten_fla_android.so'


class PipelineV2Test(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / 'attempt'
        self.spec_path = self.root / 'experiment.json'
        self.runner = self.root / 'runner.json'
        self.d1 = self.root / 'd1.jsonl'
        self.binary = FIXTURE / MODULE
        capture = legacy(FIXTURE / 'lesson_score_trace_raw.log', 'fixture')
        with self.d1.open('w', encoding='utf-8') as stream:
            for run in capture['runs']:
                identity = {'run_id': 'lesson-fixture', 'thread_id': 1, 'invocation_id': run['run_id']}
                self.line(stream, dict(identity, type='enter', module=MODULE, input=run['input']))
                for event in run['events']:
                    start = event['start']['module_offset']
                    end = hex(int(start, 16) + 4)
                    self.line(stream, dict(identity, type='block', event_index=event['event_index'],
                                          start={'module': MODULE, 'module_offset': start},
                                          end={'module': MODULE, 'module_offset': end},
                                          raw=['block', start, end]))
                self.line(stream, dict(identity, type='leave', return_value=run['return_value']))
        self.write(self.runner, {
            'command': [sys.executable, str(ROOT/'demo_path_check.py'), 'lesson_score', '{binary}', '{input}'],
            'inputs': [0, 2], 'profile': 'fixture',
        })
        self.spec = {
            'binary': str(self.binary), 'disasm': str(FIXTURE/'lesson_score_trace_disasm.txt'),
            'function': 'lesson_score', 'module': MODULE, 'd1': self.d1.name, 'runner_spec': self.runner.name,
        }

    @staticmethod
    def line(stream, value):
        stream.write(json.dumps(value) + '\n')

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value), encoding='utf-8')

    def run_pipeline(self, expected, *arguments):
        self.write(self.spec_path, self.spec)
        result = subprocess.run(
            [sys.executable, str(ROOT/'pipeline_v2.py'), str(self.spec_path),
             '--output', str(self.out), *map(str, arguments)],
            text=True, capture_output=True, timeout=90,
        )
        self.assertEqual(result.returncode, expected, f'{result.stdout}\n{result.stderr}')
        return result

    def result(self, name):
        return json.loads((self.out/(name + '.json')).read_text(encoding='utf-8'))

    def probe_capture(self, plan, *, plan_id=None):
        source = next(row for row in plan['sources'] if row['source_block'] == '0x17e0')
        identity = {'run_id': 'lesson-probe', 'thread_id': 1, 'invocation_id': 1,
                    'plan_id': plan['plan_id'] if plan_id is None else plan_id}
        capture = self.root / 'd3.jsonl'
        records = [
            {'type': 'enter', 'module': MODULE, 'window_sources': ['0x17e0']},
            {'type': 'block', 'start': {'module': MODULE, 'module_offset': '0x17e0'}},
            {'type': 'probe', 'site': source['decision_site'], 'role': 'decision',
             'source_block': '0x17e0', 'source_ordinal': 1,
             'values': {'w8': {'width': 32, 'hex': '0x00000002'}}},
            {'type': 'probe', 'site': source['transfer_site'], 'role': 'state_write',
             'source_block': '0x17e0', 'source_ordinal': 1,
             'values': {'w8': {'width': 32, 'hex': '0x81fc94e6'}}},
            {'type': 'block', 'start': {'module': MODULE, 'module_offset': '0x18f8'}},
            {'type': 'block', 'start': {'module': MODULE, 'module_offset': '0x1620'}},
            {'type': 'block', 'start': {'module': MODULE, 'module_offset': '0x1804'}},
            {'type': 'leave'},
        ]
        with capture.open('w', encoding='utf-8') as stream:
            for index, record in enumerate(records, 1):
                self.line(stream, dict(identity, **record, event_index=index))
        return capture

    def test_prepare_recovers_with_registered_rules_and_reuses_stages(self):
        self.spec['rules'] = ['fanin']
        result = self.run_pipeline(2)
        self.assertIn('D3 awaits a capture', result.stderr)
        first = self.result('attempt')
        self.assertEqual(first['status'], 'pending')
        self.assertEqual(set(first['stages']), {'0','1','2'})
        plan = self.result('compiled_probe_plan')['data']
        self.assertEqual(first['expected_plan_id'], plan['plan_id'])
        fallback, = [event for event in first['events']
                     if event['action'] == 'feedback' and event['stage'] == 2]
        self.assertEqual(fallback['action_selected'], 'use_registered_rule')
        feedback = self.result(Path(fallback['result']).stem)
        self.assertEqual(feedback['model']['online_calls_this_run'], 0)
        self.run_pipeline(2)
        resumed = self.result('attempt')
        self.assertEqual(resumed['stages'], first['stages'])
        self.assertEqual(resumed['events'][:len(first['events'])], first['events'])
        self.assertFalse(any(event['action'] == 'start' for event in resumed['events'][len(first['events']):]))

    def test_rejects_changed_d1_and_stale_d3_plan(self):
        self.spec['d1_sha256'] = hashlib.sha256(self.d1.read_bytes()).hexdigest()
        self.run_pipeline(2)
        first = self.result('attempt')
        plan = self.result('compiled_probe_plan')['data']
        stale = self.probe_capture(plan, plan_id='0'*64)
        result = self.run_pipeline(2, '--d3', stale)
        self.assertIn('plan', result.stderr)
        after_stale = self.result('attempt')
        self.assertEqual(after_stale['stages'], first['stages'])
        self.assertNotIn('d3_sha256', after_stale)
        self.assertFalse((self.out/'repaired.so').exists())
        with self.d1.open('a', encoding='utf-8') as stream:
            stream.write('\n')
        rejected = self.run_pipeline(2)
        self.assertIn('D1 source changed', rejected.stderr)
        after_change = self.result('attempt')
        self.assertEqual(after_change['attempt_id'], after_stale['attempt_id'])
        self.assertEqual(after_change['stages'], after_stale['stages'])

    def test_decisive_registered_subset_can_prepare_without_fallback(self):
        self.spec['rules'] = sorted(CORE_RULES)
        result = self.run_pipeline(2)
        self.assertIn('D3 awaits a capture', result.stderr)
        first = self.result('attempt')
        self.assertFalse(first['rule_sets'])
        self.assertFalse(any(event['action'] == 'feedback' and event['stage'] == 2
                             for event in first['events']))
        rules = self.result('structure_candidates')['data']['rules_enabled']
        self.assertEqual(set(rules), CORE_RULES)

    def test_expected_capture_hash_blocks_publication(self):
        self.spec['d1_sha256'] = '0'*64
        result = self.run_pipeline(2)
        self.assertIn('D1:', result.stderr)
        self.assertIn('SHA-256 differs', result.stderr)
        self.assertEqual(set(self.result('attempt')['stages']), {'0'})
        self.assertFalse((self.out/'indexed_trace.json').exists())
        con = sqlite3.connect(str(self.out/'trace.sqlite'))
        try:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM shards').fetchone()[0], 0)
        finally:
            con.close()

    def test_prepare_repairs_a_sealed_shard_without_replaying_stages(self):
        self.run_pipeline(2)
        first = self.result('attempt')
        handoff = self.result('indexed_trace')
        sealed = self.out/'trace.sqlite.shards'/(handoff['sha256'] + '.jsonl')
        original = sealed.read_bytes()
        sealed.write_bytes(b'?' + original[1:])
        self.run_pipeline(2, '--verify-shard')
        self.assertEqual(sealed.read_bytes(), original)
        self.assertEqual(self.result('attempt')['stages'], first['stages'])

    def test_attempt_lock_prevents_concurrent_publish(self):
        self.out.mkdir()
        lock = sqlite3.connect(str(self.out/'attempt.lock.sqlite'))
        try:
            lock.execute('BEGIN EXCLUSIVE')
            result = self.run_pipeline(1)
            self.assertIn('locked', result.stderr)
            self.assertFalse((self.out/'attempt.json').exists())
        finally:
            lock.close()

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Unicorn fixture runner unavailable')
    def test_resume_verifies_fixture_and_reaches_final_review_gate(self):
        self.spec['fixture_path_check'] = True
        self.run_pipeline(2)
        plan = self.result('compiled_probe_plan')['data']
        capture = self.probe_capture(plan)
        result = self.run_pipeline(2, '--d3', capture)
        self.assertIn('D7 pending_review', result.stderr)
        completed = self.result('attempt')
        self.assertEqual(set(completed['stages']), set(map(str, range(7))))
        verification = self.result('verification_report')['data']
        self.assertEqual(verification['status'], 'passed')
        self.assertEqual(verification['behavior']['status'], 'passed')
        self.assertEqual(self.result('v2_path_check')['status'], 'passed')
        review = self.result('v2_quality_report')
        self.assertEqual(review['status'], 'pending_review')
        self.assertEqual(review['model']['online_calls_this_run'], 0)
        original_capture = capture.read_bytes()
        with capture.open('a', encoding='utf-8') as stream:
            stream.write('\n')
        changed = self.run_pipeline(2, '--d3', capture)
        self.assertIn('D3 capture changed', changed.stderr)
        self.assertEqual(self.result('attempt')['stages'], completed['stages'])
        capture.write_bytes(original_capture)

        request = review['model']['request']
        proposal = {'schema_version': 1, 'candidate_id': request['candidate_id'],
                    'disposition': 'ready', 'findings': [], 'promotion': []}
        saved = self.root / 'synthetic_saved_review.json'
        self.write(saved, {'request': request, 'proposal': dict(proposal, candidate_id='wrong')})
        stale = self.run_pipeline(2, '--d3', capture, '--saved-review', saved)
        self.assertIn('pending_review', stale.stderr)
        self.assertEqual(self.result('v2_quality_report')['model']['status'], 'model_failed')
        self.write(saved, {'request': request, 'proposal': proposal})
        self.run_pipeline(0, '--d3', capture, '--saved-review', saved)
        reviewed = self.result('v2_quality_report')
        self.assertEqual(reviewed['status'], 'deliverable')
        self.assertEqual(reviewed['model']['adapter'], 'replay')
        self.assertEqual(reviewed['model']['online_calls_this_run'], 0)
        self.assertEqual(self.result('attempt')['stages'], completed['stages'])

        targets = dict(review['quality_targets'], required_observable_fields=['output'])
        report, request = build_quality(self.out, targets=targets)
        self.assertIsNone(request)
        self.assertIn('required_observable_fields_missing', [row['reason_code'] for row in report['issues']])

        artifact = self.result('verification_report')
        behavior = artifact['data']['behavior']
        behavior['runner_spec']['observable_fields'] = ['output']
        for case in behavior['cases']:
            for side in ('original', 'patched'):
                case[side]['stdout'] += '\nOBSERVABLES: {"output":"ab123456"}\n'
            case['observable_comparison'] = compare_observables(case['original']['stdout'],
                                                               case['patched']['stdout'], ['output'])
        self.write(self.out/'verification_report.json', artifact)
        report, request = build_quality(self.out, targets=targets)
        self.assertEqual(report['issues'], [])
        self.assertEqual(request['evidence']['behavior:case:0']['observables'], {'output': 'ab123456'})
        self.assertEqual(request['evidence']['behavior:case:0']['runner_result'],
                         behavior['cases'][0]['original']['return_value'])

        verification = artifact['data']
        memory_check = {'status': 'passed', 'method': 'unicorn_memory_access_sequence', 'profile': 'emulator',
                        **{key: verification[key] for key in ('function', 'plan_hash', 'original_sha256', 'patched_sha256')},
                        'cases': [{'input': 0, 'match': True, 'first_difference': None,
                                   'original_memory_sha256': 'a' * 64, 'patched_memory_sha256': 'a' * 64,
                                   'original_accesses': 4, 'patched_accesses': 4,
                                   'original_output': 'ab123456', 'patched_output': 'ab123456'}]}
        targets['required_path_check_method'] = memory_check['method']
        self.write(self.out/'v2_path_check.json', memory_check)
        report, request = build_quality(self.out, targets=targets)
        self.assertIsNone(request)
        self.assertIn({'earliest_stage': 6, 'reason_code': 'supplemental_path_check_inputs_missing', 'inputs': [2]},
                      report['issues'])

        memory_check['cases'].append(dict(memory_check['cases'][0], input=2))
        self.write(self.out/'v2_path_check.json', memory_check)
        report, request = build_quality(self.out, targets=targets)
        self.assertEqual(report['issues'], [])
        self.assertIn('artifact:v2_path_check', request['evidence_refs'])

        memory_check['cases'][0]['patched_memory_sha256'] = 'b' * 64
        self.write(self.out/'v2_path_check.json', memory_check)
        report, request = build_quality(self.out, targets=targets)
        self.assertIsNone(request)
        self.assertIn('supplemental_path_check_difference', [row['reason_code'] for row in report['issues']])

        behavior['cases'][0]['patched']['stdout'] = behavior['cases'][0]['patched']['stdout'].replace(
            'ab123456', 'ab123457')
        self.write(self.out/'verification_report.json', artifact)
        report, request = build_quality(self.out, targets=targets)
        self.assertIsNone(request)
        self.assertIn('observable_fields_differ', [row['reason_code'] for row in report['issues']])


if __name__ == '__main__':
    unittest.main()
