import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from capture_host import CaptureWriter, encode
from normalize_capture import normalize
from probe import digest, normalize_probe_capture, selected_structure_id
from probe_reuse import query_probe


class CaptureWriterTests(unittest.TestCase):
    def test_legacy_import_directs_boundaries_and_truncation_to_v2_index(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'd1.jsonl'
            ident = {'run_id': 'run', 'thread_id': 1, 'invocation_id': 1}
            entry = dict(ident, type='enter', module='target', input=7)
            for kind in ('boundary', 'truncated', 'lost'):
                path.write_bytes(encode(entry) + encode(dict(ident, type=kind, event_index=1)))
                with self.assertRaisesRegex(ValueError, 'index_trace.py ingest'):
                    normalize(path, 'binary', 'target')

    def test_completed_call_survives_byte_limit_and_other_active_calls_are_truncated(self):
        stream = io.BytesIO()
        writer = CaptureWriter(stream, 900, 10, 100, 'r')
        for thread, call, kind, fields in (
            (1, 1, 'enter', {'input': 7, 'module': 'target'}),
            (1, 1, 'leave', {'return_value': 8}),
            (7, 2, 'enter', {'input': 7, 'module': 'target'}),
            (9, 3, 'enter', {'input': 8, 'module': 'target'}),
            (7, 2, 'block', {'event_index': 1, 'raw': ['x' * 1000]}),
        ):
            writer.message({'type': 'send', 'payload': dict(
                run_id='r', thread_id=thread, invocation_id=call, type=kind, **fields)})
        events = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([e['type'] for e in events],
                         ['enter', 'leave', 'enter', 'enter', 'truncated', 'truncated'])
        self.assertEqual([e['last_reliable_event_index'] for e in events[-2:]], [0, 0])
        self.assertLessEqual(len(stream.getvalue()), 900)
        self.assertEqual(writer.summary(0)['complete_calls'], 1)

    def test_host_event_limit_and_probe_indices(self):
        stream = io.BytesIO()
        writer = CaptureWriter(stream, 4000, 1, 1, 'run', 'plan')
        ident = {'run_id': 'run', 'thread_id': 1, 'invocation_id': 1, 'plan_id': 'plan'}
        for index, kind in enumerate(('enter', 'block', 'block', 'leave'), 1):
            writer.message({'type': 'send', 'payload': dict(ident, type=kind, event_index=index)})
        writer.message({'type': 'send', 'payload': {'type': 'capture_status', 'run_id': 'run'}})
        out = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([e['type'] for e in out], ['enter', 'block', 'truncated'])
        self.assertEqual(out[-1]['last_reliable_event_index'], 2)
        self.assertEqual(out[-1]['reason'], 'host_event_limit')
        self.assertTrue(writer.done.is_set())

    def test_timeout_preserves_terminal_marker_and_other_traffic_is_ignored(self):
        stream = io.BytesIO()
        writer = CaptureWriter(stream, 500, 1, 1, 'r')
        event = {'type': 'enter', 'run_id': 'r', 'thread_id': 7, 'invocation_id': 1}
        writer.message({'type': 'send', 'payload': event})
        writer.stop('wall_clock_limit')
        writer.message({'type': 'send', 'payload': dict(event, type='leave')})
        out = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([e['type'] for e in out], ['enter', 'truncated'])
        self.assertEqual(out[-1]['reason'], 'wall_clock_limit')


class ProbeReuseTests(unittest.TestCase):
    def setUp(self):
        self.structure = {'candidates': [{'hub': '0x20', 'dispatcher_blocks': ['0x20'],
                                         'execution_entries': ['0x30']}],
                          'selected_candidate': '0x20'}
        self.plan = {'binary_id': 'sample', 'function': 'score', 'strategy': 'stack_slot_v1',
                     'structure_id': selected_structure_id(self.structure, 'sample'),
                     'sources': [{'source_block': '0x10', 'end_exclusive': '0x20',
                                  'transfer_site': '0x14', 'decision_site': None,
                                  'register': 'w1', 'width': 32, 'location': 'sp+0x4'}],
                     'probes': [{'source_block': '0x10', 'site': '0x14', 'role': 'state_write',
                                 'registers': ['w1'], 'phase': 'before', 'width': 32}],
                     'unsupported': []}
        self.plan['plan_id'] = digest(self.plan)
        self.question = {'source': '0x10', 'site': '0x14', 'role': 'state_write',
                         'phase': 'before', 'field': 'w1'}

    def capture(self, invocation, end, *, boundary=False):
        identity = dict(run_id='r', thread_id=4, invocation_id=invocation,
                        plan_id=self.plan['plan_id'])
        events = [{'type': 'enter', 'module': 'target'},
                  {'type': 'block', 'start': {'module': 'target', 'module_offset': '0x10'}},
                  {'type': 'probe', 'site': '0x14', 'role': 'state_write', 'source_block': '0x10',
                   'source_ordinal': 1, 'values': {'w1': {'width': 32, 'hex': '0x00000003'}}},
                  {'type': 'block', 'start': {'module': 'target', 'module_offset': '0x20'}}]
        if boundary:
            events.append({'type': 'boundary'})
        events.append({'type': 'block', 'start': {'module': 'target', 'module_offset': '0x30'}})
        if end == 'truncated':
            events.append({'type': 'truncated', 'reason': 'device_event_limit',
                           'last_reliable_event_index': len(events)})
        else:
            events.append({'type': 'leave'})
        return [dict(event, **identity, event_index=index)
                for index, event in enumerate(events, 1)]

    def normalize(self, events, **limits):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'probe.jsonl'
            data = b''.join(encode(event) for event in events)
            path.write_bytes(data)
            out = normalize_probe_capture(path, 'sample', self.plan, self.structure, {}, **limits)
            self.assertEqual(out['capture_source']['sha256'], hashlib.sha256(data).hexdigest())
            return out

    def test_reuse_and_recollection_do_not_mix_invocations(self):
        partial = self.capture(1, 'truncated')
        complete = self.capture(2, 'leave')
        # Interleave two calls in overlapping time.
        out = self.normalize([event for pair in zip(partial, complete) for event in pair])
        self.assertIn('capture_truncated', out['records'][0]['quality']['missing'])
        self.assertEqual(out['diagnostics'][-1]['reason'], 'device_event_limit')
        result = query_probe(self.plan, out, **self.question, capture_id=('r', 4, 1))
        self.assertEqual((result['action'], result['reason']), ('recollect', 'incomplete_window'))
        result = query_probe(self.plan, out, **self.question, capture_id=('r', 4, 2))
        self.assertEqual(result['action'], 'reuse')
        self.assertEqual(result['matches'][0]['value']['hex'], '0x00000003')

    def test_boundary_blocks_pairing_and_byte_limit_fails_closed(self):
        events = self.capture(1, 'leave', boundary=True)
        out = self.normalize(events)
        self.assertEqual(out['records'][0]['route']['eventual_target'], None)
        with self.assertRaisesRegex(ValueError, 'import byte limit'):
            self.normalize(events, max_bytes=100)

    def test_missing_or_stale_values_and_unsupported_phase(self):
        result = query_probe(self.plan, None, **self.question)
        self.assertEqual((result['action'], result['reason']), ('recollect', 'value_not_captured'))
        stale = self.normalize(self.capture(1, 'leave'))
        stale['plan_id'] = 'older_plan'
        result = query_probe(self.plan, stale, **self.question)
        self.assertEqual((result['action'], result['reason']), ('recollect', 'stale_observations'))
        result = query_probe(self.plan, stale, **dict(self.question, phase='after'))
        self.assertEqual((result['action'], result['reason']), ('unsupported', 'measurement_absent_from_plan'))
        current = dict(self.structure, rules_enabled=['changed'])
        result = query_probe(self.plan, stale, **self.question, current_structure=current)
        self.assertEqual((result['action'], result['reason']), ('recompile', 'stale_compiled_plan'))


if __name__ == '__main__':
    unittest.main()
