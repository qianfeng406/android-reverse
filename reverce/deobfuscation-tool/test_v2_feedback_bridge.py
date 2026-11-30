import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from discover import DEFAULT_RULES
from probe import ProbeCapabilityGap, compile_plan, digest, selected_structure_id
from v2_feedback_bridge import issue_for
from v2_quality import feedback_request
from v2_stage_policy import decide_issue
from validation import validate


class FeedbackBridgeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        self.bid = '1'*64
        hub = {'hub': '0x10', 'state_slot': 'sp+0xc', 'state_writers': ['0x20', '0x30'],
               'comparison_blocks': ['0x10'], 'fan_in': 2, 'counterexamples': []}
        self.structure = {'rules_enabled': list(DEFAULT_RULES), 'candidates': [hub],
                          'selected_candidate': '0x10', 'observed_graph': {'observed_transitions': []}}
        proof_id = {'structure_id': selected_structure_id(self.structure, self.bid),
                    'plan_id': 'local', 'function': 'fixture'}
        self.data = {
            'binary_manifest': {},
            'structure_candidates': self.structure,
            'probe_plan': {'candidate_hub': hub['hub']},
            'instruction_table': {'function': 'fixture','source_sha256': 'source', 'instructions': [
                {'module_offset': '0x20', 'mnemonic': 'tst', 'operands': 'w1, w2'}]},
            'static_cfg': {'function': 'fixture','source_sha256': 'source', 'blocks': [
                {'start': '0x20', 'end_exclusive': '0x24', 'successors': []}]},
            'compiled_probe_plan': dict(proof_id, unsupported=[]),
            'transition_observations': dict(proof_id, diagnostics=[], unpaired_events=[], records=[
                {'id': 'witness', 'quality': {'complete': True},
                 'origin': {'source_block': '0x20'}, 'route': {'eventual_target': '0x30'}}]),
        }
        for key in self.data:
            (self.out/(key+'.json')).touch()
        mocked = patch('v2_feedback_bridge.read', side_effect=lambda _, key, *args:
                       {'data': self.data[key], 'binary_id': self.bid})
        mocked.start()
        self.addCleanup(mocked.stop)

    def add_inference(self, rows):
        names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_observations')
        proof = {k: self.data['compiled_probe_plan'][k] for k in ('plan_id','structure_id','function')}
        proof['input_hashes'] = {key: digest(self.data[key]) for key in names}
        self.data['transition_rules'] = dict(proof, rules=[])
        self.data['unresolved_rules'] = dict(proof, unresolved=rows)

    def assert_action(self, stage, action):
        issue = issue_for(self.out, stage)
        self.assertEqual(decide_issue(issue)['action'], action)
        return issue

    def test_supported_structure_has_no_diagnostic(self):
        self.assertIsNone(issue_for(self.out, 2))
        self.structure['rules_enabled'].remove('provenance')
        self.assertIsNone(issue_for(self.out, 2))
        self.structure['rules_enabled'].append('provenance')
        self.structure['candidates'] = []
        self.structure['selected_candidate'] = None
        self.assert_action(2, 'pending')
        self.structure['rules_enabled'].remove('fanin')
        issue = self.assert_action(2, 'use_registered_rule')
        self.assertEqual(issue['evidence']['d2:registered_options'], ['fanin'])

    def test_probe_quality_before_semantics(self):
        self.assertIsNone(issue_for(self.out, 3))
        self.data['compiled_probe_plan']['unsupported'] = [
            {'source_block': '0x20', 'reason': 'state_write_count', 'sites': ['0x20']}]
        issue = self.assert_action(3, 'diagnose')
        request = feedback_request(issue, decide_issue(issue), self.bid)
        self.assertEqual(request['available_probe_sites'], ['0x20'])
        observed = self.data['transition_observations']
        observed['records'][0]['quality']['complete'] = False
        self.assert_action(3, 'recollect')
        observed['plan_id'] = 'stale'
        self.assert_action(3, 'refresh_inputs')

    def test_register_handoff_records_a_missing_d3_planner_if_unregistered(self):
        candidate = self.structure['candidates'][0]
        candidate.pop('state_slot')
        candidate['state_carrier'] = {'kind': 'register', 'register': 'w17', 'width': 32}
        self.structure['d2_composition'] = {'recipes': ['register_comparison_chain_v1'],
                                            'exhausted': True, 'diagnostic_regions': []}
        (self.out/'compiled_probe_plan.json').unlink()
        self.assertIsNone(issue_for(self.out, 2))
        with patch.dict('probe.PLANNER_BY_CARRIER', {'stack_slot': 'stack_slot_v1'}, clear=True):
            issue = self.assert_action(3, 'pending')
            self.assertEqual(issue['earliest_stage'], 3)
            self.assertEqual(issue['root_cause'], 'probe_capability_missing')
            self.assertEqual(issue['capability_gap']['carrier'], candidate['state_carrier'])
            self.assertEqual(decide_issue(issue)['capability_gap'], issue['capability_gap'])
            with self.assertRaises(ProbeCapabilityGap):
                compile_plan(self.data['instruction_table'], self.data['static_cfg'], self.structure,
                             self.data['probe_plan'], self.bid)

    def test_corrupt_register_handoff_cannot_select_a_planner(self):
        from test_d2_composition import register_router, run_d2

        structure, _ = run_d2(register_router())
        validate('structure_candidates', structure, self.bid)
        candidate = structure['candidates'][0]
        for mutation in ({'state_slot': 'sp+0x10'}, {'state_writers': [candidate['hub']]},
                         {'comparison_points': []}, {'observation_windows': []}):
            with self.subTest(mutation=mutation):
                broken = deepcopy(structure)
                broken['candidates'][0].update(mutation)
                with self.assertRaisesRegex(ValueError, 'register candidate|register handoff'):
                    validate('structure_candidates', broken, self.bid)
        broken = deepcopy(structure)
        broken['selected_candidate'] = None
        with self.assertRaisesRegex(ValueError, 'selected proof'):
            validate('structure_candidates', broken, self.bid)
        binding = next(row for row in broken['d2_composition']['bindings'] if row['status'] == 'supported')
        binding['roles']['F']['status'] = 'missing'
        with self.assertRaisesRegex(ValueError, 'supported binding roles'):
            validate('structure_candidates', broken, self.bid)

    def test_partial_sample_and_unknown_definition_need_different_followup(self):
        missing = {'source_block': '0x30', 'reason': 'missing_observation'}
        unknown = {'source_block': '0x20', 'reason': 'unknown_final_register_state:0x20'}
        self.add_inference([missing, unknown])
        issue = self.assert_action(4, 'recollect')
        self.assertEqual((issue['earliest_stage'], issue['sources']), (3, ['0x30']))
        self.add_inference([unknown])
        self.assertEqual(self.assert_action(4, 'diagnose')['earliest_stage'], 4)

    def test_inference_conflict_requires_retest_and_downstream_reuses_problem(self):
        row = {'source_block': '0x20', 'reason': 'observation_conflict', 'observation_id': 'witness'}
        self.add_inference([row])
        self.assert_action(4, 'recollect')
        row['reason'] = 'unsupported_instruction:0x20:tst'
        upstream = self.assert_action(4, 'diagnose')
        names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_rules')
        self.data['patch_plan'] = {'plan_id': 'local', 'unresolved': [row],
                                   'input_hashes': {key: digest(self.data[key]) for key in names}}
        downstream = self.assert_action(5, 'reuse_issue')
        self.assertEqual(downstream['upstream_issue'], upstream['evidence_version'])


if __name__ == '__main__':
    unittest.main()
