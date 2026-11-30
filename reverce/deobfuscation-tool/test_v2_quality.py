import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from v2_quality import feedback_request, temporary_rules
from probe import digest
from v2_review import PROMPTS, REVIEW_SCHEMA, dispatch, isolated_options, validate_final
from v2_stage_policy import decide_issue


def issue(**changes):
    base = {'stage': 4, 'root_cause': 'unknown_relevant_definition', 'quality': 'complete',
            'earliest_stage': 4, 'evidence_version': 'v4', 'affects_proof_or_quality': True,
            'strategies_exhausted': True, 'evidence_refs': ['observation:1'],
            'evidence': {'observation:1': {'decision': 1}}, 'tried_actions': ['slice']}
    return dict(base, **changes)


class GatesTest(unittest.TestCase):
    def test_script_before_diagnosis_and_upstream_dedup(self):
        options = [{'action': 'recollect', 'id': 'large', 'expected_fact': 'value', 'cost': 2},
                   {'action': 'query_window', 'id': 'small', 'expected_fact': 'value', 'cost': 1}]
        cases = [
            ({'quality': 'truncated', 'script_budget_remaining': 1}, 'recollect'),
            ({'quality': 'device_unavailable', 'script_budget_remaining': 1}, 'recover_runner'),
            ({'stage': 5, 'upstream_issue': 'D4-def'}, 'reuse_issue'),
            ({'script_options': options, 'script_budget_remaining': 1}, 'query_window'),
            ({'script_options': options, 'tried_actions': ['small']}, 'pending'),
            ({'root_cause': 'reproduced_contradiction'}, 'pending'),
            ({'root_cause': 'reproduced_contradiction', 'independent_retest': True}, 'diagnose'),
            ({'stage': 1, 'earliest_stage': 1}, 'pending'),
            ({'handoff_ready': True}, 'handoff'),
        ]
        for changes, action in cases:
            with self.subTest(changes=changes):
                self.assertEqual(decide_issue(issue(**changes))['action'], action)

    def test_issue_cache_and_distinct_budgets(self):
        first = issue()
        request = feedback_request(first, decide_issue(first), 'a'*64)
        proposal = {'schema_version': 1, 'stage': 4, 'binary_id': 'a'*64,
                    'reason_code': first['root_cause'], 'next_action': 'inspect',
                    'rule_ids': [], 'probe_sites': [],
                    'findings': [{'explanation': 'Distinguish static definition from observed value.',
                                  'evidence_refs': ['observation:1']}]}
        model = {'provider': 'codex_exec', 'name': 'test'}
        with tempfile.TemporaryDirectory() as path:
            out = Path(path)
            with patch('v2_review.live_proposal', return_value={'proposal': proposal, 'usage': {'input_tokens': 321}}) as call:
                result = dispatch(out, 'feedback', request, model, True, None, 1, 1, 20000, 1024)
                self.assertEqual(result['online_calls_this_run'], 1)
                self.assertEqual(result['usage']['input_tokens'], 321)
                repeated = dispatch(out, 'feedback', request, model, True, None, 1, 1, 20000, 1024)
                self.assertEqual(repeated['status'], 'proposed')
                self.assertTrue(repeated['reused'])
                self.assertEqual(repeated['online_calls_this_run'], 0)
                self.assertEqual(call.call_count, 1)
                distinct = dict(request, evidence_version='new')
                self.assertEqual(dispatch(out, 'feedback', distinct, model, True, None, 1, 1, 20000, 1024)
                                 ['status'], 'call_budget_exhausted')
                self.assertEqual(dispatch(out, 'feedback', distinct, model, True, None, 1, 1, 16, 8)
                                 ['status'], 'request_budget_exhausted')


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.request = {'candidate_id': 'test', 'evidence_refs': ['quality:summary'], 'temporary_rules': []}
        self.proposal = {'schema_version': 1, 'candidate_id': 'test', 'disposition': 'ready',
                         'findings': [], 'promotion': []}

    def test_replay_citations_and_changed_candidate(self):
        with tempfile.TemporaryDirectory() as path:
            out = Path(path)
            saved = out/'saved.json'

            def replay(request, proposal):
                saved.write_text(json.dumps({'request': request, 'proposal': proposal}), encoding='utf-8')
                return dispatch(out, 'final', self.request, {}, False, saved, 1, 1, 20000, 1024)

            result = replay(self.request, self.proposal)
            self.assertEqual(result['status'], 'proposed')
            self.assertEqual(result['online_calls_total'], 0)
            self.assertEqual(replay(dict(self.request, candidate_id='old'), self.proposal)['status'], 'model_failed')
            invalid = dict(self.proposal, findings=[{'evidence_refs': ['unknown'], 'blocking': False,
                                                    'explanation': 'Invalid citation', 'earliest_stage': 3}])
            self.assertEqual(replay(self.request, invalid)['status'], 'model_failed')
            blocked = dict(self.proposal, disposition='needs_work', findings=[
                {'evidence_refs': ['quality:summary'], 'blocking': True,
                 'explanation': 'Repeat the check', 'earliest_stage': 6}])
            self.assertEqual(replay(self.request, blocked)['status'], 'proposed')

    def test_unavailable_model_and_new_final_candidate(self):
        profile = {'provider': 'codex_exec'}
        with tempfile.TemporaryDirectory() as path:
            with patch('v2_review.live_proposal', side_effect=OSError('offline')) as model:
                args = (profile, True, None, 1, 1, 20000, 1024)
                out = Path(path)
                self.assertEqual(dispatch(out, 'final', self.request, *args)['status'], 'model_failed')
                self.assertEqual(dispatch(out, 'final', self.request, *args)['status'], 'call_budget_exhausted')
                self.assertEqual(dispatch(out, 'final', dict(self.request, candidate_id='new'), *args)
                                 ['status'], 'model_failed')
                self.assertEqual(model.call_count, 2)

    def test_promotion_requires_cross_sample_citations(self):
        key = 'rule:test_rule'
        checks = [{'sample': 'a', 'kind': 'positive', 'passed': True, 'evidence_ref': 'regression:a'},
                  {'sample': 'b', 'kind': 'negative', 'passed': True, 'evidence_ref': 'regression:b'}]
        rule = {'rule_id': 'test_rule', 'address_specific': False, 'regressions': checks}
        recommendation = {'rule_id': 'test_rule', 'recommendation': 'eligible',
                          'evidence_refs': [key, 'regression:a', 'regression:b'], 'missing_regressions': []}
        proposal = dict(self.proposal, promotion=[recommendation])
        request = dict(self.request, temporary_rules=temporary_rules({'temporary_rules': [rule]}),
                       evidence_refs=recommendation['evidence_refs'])
        self.assertEqual(validate_final(request, proposal), proposal)
        with self.assertRaisesRegex(ValueError, 'cross-sample'):
            validate_final(request, dict(proposal, promotion=[dict(recommendation, evidence_refs=[key])]))
        request['temporary_rules'][0]['address_specific'] = True
        with self.assertRaisesRegex(ValueError, 'address-specific'):
            validate_final(request, proposal)

    def test_actual_provider_usage_and_failed_attempt_charge(self):
        profile = {'provider': 'codex_exec'}
        with tempfile.TemporaryDirectory() as path:
            out = Path(path)
            args = (profile, True, None, 1, 1, 7000, 1024, 31000, 6000)
            with patch('v2_review.live_proposal', side_effect=[
                {'proposal': self.proposal, 'usage': {'input_tokens': 20000, 'output_tokens': 120}},
                OSError('offline'),
            ]) as model:
                complete = dispatch(out, 'final', self.request, *args)
                self.assertEqual(complete['status'], 'proposed')
                self.assertEqual(complete['aggregate_tokens']['actual'], 20120)
                self.assertEqual(complete['aggregate_tokens_remaining'], 10880)
                failure = dispatch(out, 'final', dict(self.request, candidate_id='new'), *args)
                self.assertEqual(failure['status'], 'model_failed')
                self.assertEqual(failure['aggregate_tokens']['estimated'], failure['provider_token_reservation'])
                exhausted = dispatch(out, 'final', dict(self.request, candidate_id='next'), *args)
                self.assertEqual(exhausted['status'], 'aggregate_token_budget_exhausted')
                self.assertEqual(model.call_count, 2)
                self.assertEqual(exhausted['aggregate_tokens']['reserved'], 0)

    def test_promotion_prompt_changes_only_rule_review_identity(self):
        model = {'provider': 'codex_exec', 'name': 'test', 'reasoning_effort': 'high'}
        rule_id = 'test_rule'
        key = 'rule:' + rule_id
        rules = temporary_rules({'temporary_rules': [{'rule_id': rule_id, 'address_specific': True}]})
        ruled = dict(self.request, temporary_rules=rules, evidence_refs=['quality:summary', key])
        bad = dict(self.proposal, promotion=[{'rule_id': rule_id, 'recommendation': 'keep_experimental',
                                             'evidence_refs': ['quality:summary'], 'missing_regressions': []}])

        def legacy_hash(request):
            return digest({'task': 'final', 'request': request, 'model': model,
                           'prompt': PROMPTS['final'], 'response_schema': REVIEW_SCHEMA})

        with tempfile.TemporaryDirectory() as path, patch('v2_review.live_proposal',
                side_effect=[{'proposal': self.proposal}, {'proposal': bad}]) as live:
            args = (model, True, None, 1, 1, 20000, 1024)
            ordinary = dispatch(Path(path), 'final', self.request, *args)
            self.assertEqual(ordinary['request_hash'], legacy_hash(self.request))
            enhanced = dispatch(Path(path), 'final', ruled, *args)
            self.assertNotEqual(enhanced['request_hash'], legacy_hash(ruled))
            prompt = live.call_args.args[2]
            self.assertIn('literal prefix rule:', prompt)
            self.assertIn('passing positive and negative', prompt)
            self.assertIn('set missing_regressions to []', prompt)
            self.assertEqual(enhanced['status'], 'model_failed')
            self.assertIn('promotion must cite the reviewed rule', enhanced['error'])

    def test_mcp_disabling_verified_before_live_review(self):
        from subprocess import CompletedProcess
        with patch('v2_review.subprocess.run', side_effect=[
            CompletedProcess([], 0, '[{"name":"server","enabled":true,"transport":{"type":"stdio"}}]'),
            CompletedProcess([], 0, '[{"name":"server","enabled":false}]'),
        ]) as command:
            options = isolated_options(Path('example'), 5)
        self.assertIn('web_search="disabled"', options)
        self.assertIn('shell_tool', options)
        self.assertIn('mcp_servers={server={command="codex",enabled=false}}', options)
        self.assertIn(options[-1], command.call_args.args[0])


if __name__ == '__main__':
    unittest.main()
