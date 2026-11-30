"""Exercise real D2 artifacts and V2 feedback with an offline model provider."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import cli
from index_trace import ingest
from probe import selected_structure_id
from test_d2_composition import BINARY_ID, counting_loop, register_router
from v2_feedback_bridge import issue_for
from v2_quality import feedback_request, main as feedback_cli
from v2_stage_policy import decide_issue


class D2CompositionFeedbackTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        cli.write(self.out, 'binary_manifest', BINARY_ID, {'sha256': BINARY_ID, 'filename': 'synthetic.so'})

    def discover(self, sample, *flags):
        instructions, cfg, trace, _ = sample
        for name, data in [('instruction_table', instructions), ('static_cfg', cfg), ('raw_trace', trace)]:
            cli.write(self.out, name, BINARY_ID, data)
        with patch.object(sys, 'argv', ['cli.py', 'discover', '--output', str(self.out), *flags]):
            cli.main()
        return issue_for(self.out, 2)

    def feedback(self, issue, *flags):
        path = self.out / 'issue.json'
        path.write_text(json.dumps(issue), encoding='utf-8')
        with redirect_stdout(io.StringIO()):
            feedback_cli(['feedback', '--output', str(self.out), '--issue', str(path), *flags])
        return json.loads((self.out / 'v2_issue_feedback.json').read_text(encoding='utf-8'))

    def test_arithmetic_counter_does_not_dispatch_d2_model(self):
        issue = self.discover(counting_loop())
        self.assertEqual(issue['root_cause'], 'no_supported_structure')
        with patch('v2_review.live_proposal') as provider:
            result = self.feedback(issue, '--use-model')
        self.assertEqual(result['decision']['action'], 'pending')
        self.assertEqual(result['model']['online_calls_this_run'], 0)
        provider.assert_not_called()

    def test_indexed_capture_matches_raw_composition_identity(self):
        sample = register_router()
        self.assertIsNone(self.discover(sample))
        raw = cli.read(self.out, 'structure_candidates', BINARY_ID)['data']
        db = self.out / 'trace.sqlite'
        path = self.out / 'capture.jsonl'
        module = 'synthetic.so'
        with path.open('w', encoding='utf-8') as stream:
            for run in sample[2]['runs']:
                identity = {key: run[key] for key in ('run_id', 'thread_id', 'invocation_id')}
                records = [dict(identity, type='enter', module=module, input=run['input'])]
                for event in run['events']:
                    address = event['start']['module_offset']
                    records.append(dict(identity, type='block', event_index=event['event_index'],
                                        start={'module': module, 'module_offset': address},
                                        end={'module': module, 'module_offset': hex(int(address, 16) + 4)}))
                records.append(dict(identity, type='leave', return_value=run['return_value']))
                for record in records:
                    stream.write(json.dumps(record) + '\n')
        receipt = ingest(db, path, BINARY_ID, module)
        self.assertIsNone(self.discover(sample, '--trace-index', str(db), '--trace-version', str(receipt['version'])))
        indexed = cli.read(self.out, 'structure_candidates', BINARY_ID)['data']
        self.assertEqual(selected_structure_id(raw, BINARY_ID), selected_structure_id(indexed, BINARY_ID))
        self.assertEqual(raw['d2_composition'], indexed['d2_composition'])

    def test_stack_only_gap_dispatches_once_for_the_same_evidence(self):
        selector = ('--strategy', 'stack_comparison_chain_v1')
        sample = register_router()
        issue = self.discover(sample, *selector)
        self.assertEqual(issue['root_cause'], 'unexplained_route')
        decision = decide_issue(issue)
        self.assertEqual(decision['action'], 'diagnose')
        request = feedback_request(issue, decision, BINARY_ID)
        self.assertIn('d2:direct_route', request['evidence_refs'])
        self.assertTrue(any(ref.startswith('trace:') for ref in request['evidence_refs']))
        self.assertTrue(any(ref.startswith('insn:') for ref in request['evidence_refs']))
        self.assertFalse(request['available_rule_ids'])
        proposal = {'schema_version': 1, 'stage': 2, 'binary_id': BINARY_ID,
                    'reason_code': issue['root_cause'], 'next_action': 'inspect',
                    'rule_ids': [], 'probe_sites': [], 'findings': [{
                        'explanation': 'Trace the state definition into each comparison.',
                        'evidence_refs': ['d2:direct_route']}]}

        structure_path = self.out / 'structure_candidates.json'
        structure_before = structure_path.read_bytes()
        with patch('v2_review.live_proposal', return_value={'proposal': proposal}) as provider:
            disabled = self.feedback(issue)
            self.assertEqual(disabled['model']['online_calls_this_run'], 0)
            first = self.feedback(issue, '--use-model')
            repeated_issue = self.discover(sample, *selector)
            repeated = self.feedback(repeated_issue, '--use-model')
            self.assertEqual(first['model']['status'], 'proposed')
            self.assertEqual(first['model']['online_calls_this_run'], 1)
            self.assertEqual(repeated_issue['evidence_version'], issue['evidence_version'])
            self.assertTrue(repeated['model']['reused'])
            self.assertEqual(repeated['model']['online_calls_this_run'], 0)
            provider.assert_called_once()
        self.assertEqual(structure_path.read_bytes(), structure_before)

        changed = self.discover(register_router(base=0x10c0), *selector)
        self.assertNotEqual(changed['evidence_version'], issue['evidence_version'])
        self.assertIsNone(self.discover(sample))
        with patch.object(sys, 'argv', ['cli.py', 'plan-probes', '--output', str(self.out)]):
            cli.main()
        gap = issue_for(self.out, 3)
        self.assertEqual(gap['root_cause'], 'probe_capture_required')
        self.assertEqual(decide_issue(gap)['action'], 'recollect')
        compiled = cli.read(self.out, 'compiled_probe_plan', BINARY_ID)['data']
        self.assertEqual(compiled['strategy'], 'register_v1')


if __name__ == '__main__':
    unittest.main()
