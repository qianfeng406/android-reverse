"""Regression coverage for graph scope, evidence windows and shard publication."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from index_trace import d2_summary, graph, ingest, occurrences, verify_receipt, window


MODULE = 'libdemo.so'


def event(kind, index=None, start=None, *, run='r', tid=1, call=1, module=MODULE, **metadata):
    record = dict(type=kind, run_id=run, thread_id=tid, invocation_id=call, **metadata)
    if kind == 'enter':
        record.update(module=MODULE, input=call)
    if kind == 'leave':
        record['return_value'] = 0
    if index is not None:
        record['event_index'] = index
    if start is not None:
        record['start'] = {'module': module, 'module_offset': hex(start)}
        record['end'] = {'module': module, 'module_offset': hex(start + 4)}
    return record


class IndexTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'index.sqlite'

    def ingest(self, records, **options):
        raw = self.root / 'capture.jsonl'
        raw.write_bytes(b''.join(json.dumps(row).encode() + b'\r\n' for row in records))
        return ingest(self.db, raw, 'sample', MODULE, **options)

    def window(self, start, end, **budgets):
        return window(self.db, 'sample', MODULE, 'r', 1, 1, start, end, **budgets)

    def test_interleaving_shared_hub_and_replay(self):
        records = [
            event('enter'), event('enter', tid=2),
            event('block', 1, 0x10), event('block', 1, 0x20, tid=2),
            event('block', 2, 0x30), event('block', 2, 0x30, tid=2),
            event('block', 3, 0x40), event('block', 3, 0x50, tid=2),
            event('leave'), event('leave', tid=2),
        ]
        first = self.ingest(records)
        g = graph(self.db)
        self.assertEqual(first['complete'], 2)
        self.assertEqual(g['nodes_total'], 5)
        self.assertEqual(
            [(edge['source'], edge['target']) for edge in g['edges']],
            [('0x10', '0x30'), ('0x20', '0x30'), ('0x30', '0x40'), ('0x30', '0x50')])
        self.assertEqual([i['new_edges'] for i in g['invocations']], [2, 2])
        self.assertTrue(self.ingest(records)['duplicate'])
        self.assertEqual(graph(self.db), g)

        result = self.window(1, 3)
        self.assertTrue(result['continuous'])
        self.assertEqual([entry['record'] for entry in result['events']], records[2:8:2])
        self.assertEqual(result['read_bytes'], sum(entry['length'] for entry in result['events']))
        self.assertLess(result['read_bytes'], first['bytes'])

        page = occurrences(self.db, 'sample', MODULE, 0x30, limit=1)
        self.assertEqual(page['occurrences'][0]['ref'], 'trace:r:1:1:2')
        page = occurrences(self.db, 'sample', MODULE, 0x30, after=page['next_after'])
        self.assertEqual(page['occurrences'][0]['ref'], 'trace:r:2:1:2')
        self.assertIsNone(page['next_after'])

    def test_boundaries_and_quality(self):
        records = [
            event('enter'), event('block', 1, 0x10),
            event('block', 2, 0x20, module='foreign.so'),
            event('block', 3, 0x30), event('call', 4), event('block', 5, 0x40),
            event('block', 7, 0x50), event('block', 8, 0x54),
            event('truncated', 9, reason='event_limit', last_reliable_event_index=8),
            event('enter', call=2), event('block', 1, 0x90, call=2),
            event('block', 2, 0x100, call=2), event('block', 3, 0x10, call=2), event('leave', call=2),
            event('enter', call=3),
        ]
        self.assertEqual(self.ingest(records, bounds=(0x10, 0x100))['complete'], 1)
        g = graph(self.db)
        self.assertEqual([(i['status'], i['issue']) for i in g['invocations']],
                         [('partial', 'truncated'), ('complete', None), ('partial', 'missing_leave')])
        self.assertEqual([(e['source'], e['target'], e['complete_count']) for e in g['edges']],
                         [('0x50', '0x54', 0)])
        result = self.window(1, 9)
        self.assertFalse(result['continuous'])
        self.assertEqual(result['missing_events'], 1)
        self.assertEqual([boundary['reason'] for boundary in result['boundaries']],
                         ['outside_module', 'call', 'sequence_gap', 'event_limit'])
        self.assertEqual(d2_summary(self.db, MODULE, [], 'sample')['run_count'], 1)

    def test_cfg_alignment_versions_and_bounded_representatives(self):
        cfg = [
            {'start': '0x10', 'end_exclusive': '0x20'},
            {'start': '0x40', 'end_exclusive': '0x50'},
        ]
        first = [event('enter')]
        for index in range(1, 60, 2):
            first.extend([event('block', index, 0x14 if index % 4 == 1 else 0x18),
                          event('block', index + 1, 0x44)])
        first.append(event('leave'))
        self.ingest(first)
        before = graph(self.db)
        replay = [event('enter', run='r2'), event('block', 1, 0x14, run='r2'),
                  event('block', 2, 0x44, run='r2'), event('leave', run='r2')]
        self.assertEqual(self.ingest(replay)['version'], 2)
        self.assertEqual(graph(self.db, version=1), before)
        self.assertEqual(graph(self.db)['invocations'][0]['new_edges'], 0)
        summary = d2_summary(self.db, MODULE, cfg, 'sample')
        self.assertEqual(summary['run_count'], 2)
        self.assertEqual(summary['visits'], {'0x10': 31, '0x40': 31})
        self.assertEqual(summary['visit_refs']['0x10'], [f'trace:r:1:1:{idx}' for idx in range(1, 40, 2)])
        self.assertEqual(summary['observed'][0]['count'], 31)
        self.assertEqual(len(summary['observed'][0]['event_evidence']), 20)
        self.assertEqual(d2_summary(self.db, MODULE, cfg, 'sample', version=1)['run_count'], 1)

    def test_budget_abort_and_unavailable_shard(self):
        records = [event('enter'), event('block', 1, 0x10), event('leave')]
        report = self.ingest(records)
        with self.assertRaisesRegex(ValueError, 'line budget exceeded'):
            self.ingest(records, max_line_bytes=10)
        with self.assertRaisesRegex(ValueError, 'byte budget exceeded'):
            self.ingest(records, max_bytes=report['bytes'] - 1)
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.ingest([event('enter'), event('block', 1, 0x90), event('leave')])
        self.assertEqual(graph(self.db)['version'], 1)
        with self.assertRaisesRegex(ValueError, 'event budget exceeded'):
            self.window(1, 2, max_events=1)
        with self.assertRaisesRegex(ValueError, 'byte budget exceeded'):
            self.window(1, 1, max_bytes=1)
        shard = self.root / 'index.sqlite.shards' / (report['sha256'] + '.jsonl')
        shard.write_bytes(b'?')
        self.assertEqual(self.window(1, 1)['unavailable_reason'], 'record_integrity_error')
        shard.unlink()
        self.assertEqual(self.window(1, 1)['unavailable_reason'], 'missing_shard')
        self.assertEqual(graph(self.db)['nodes_total'], 1)

    def test_split_invocation_cannot_publish_a_continuation(self):
        prefix = [event('enter'), event('block', 1, 0x10)]
        self.assertEqual(self.ingest(prefix)['complete'], 0)
        self.assertEqual(graph(self.db)['invocations'][0]['issue'], 'missing_leave')
        with self.assertRaisesRegex(ValueError, 'event outside open invocation'):
            self.ingest([event('block', 2, 0x20), event('leave')])
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.ingest([*prefix, event('block', 2, 0x20), event('leave')])
        after = graph(self.db)
        self.assertEqual(after['version'], 1)
        self.assertEqual(after['edges_total'], 0)
        self.assertEqual(d2_summary(self.db, MODULE, [], 'sample')['run_count'], 0)

    def test_expected_capture_identity_and_atomic_shard_restore(self):
        records = [event('enter'), event('block', 1, 0x10), event('leave')]
        with self.assertRaisesRegex(ValueError, 'differs from expected'):
            self.ingest(records, expected_sha256='0'*64)
        with self.assertRaisesRegex(ValueError, 'unknown graph version'):
            graph(self.db)
        source = self.root/'capture.jsonl'
        original = source.read_bytes()
        expected = hashlib.sha256(original).hexdigest()
        report = self.ingest(records, expected_sha256=expected)
        with self.assertRaisesRegex(ValueError, 'differs from expected'):
            self.ingest(records, expected_sha256='0'*64)
        self.assertTrue(self.ingest(records, expected_sha256=expected)['duplicate'])
        with self.assertRaisesRegex(ValueError, 'receipt differs'):
            verify_receipt(self.db, dict(report, module='wrong.so'), source=source)
        self.assertFalse(verify_receipt(self.db, report)['restored'])

        sealed = self.root/'index.sqlite.shards'/(expected + '.jsonl')
        damaged = original.replace(b'0x10', b'0x20')
        sealed.write_bytes(damaged)
        with self.assertRaisesRegex(ValueError, 'sealed trace shard missing or damaged'):
            verify_receipt(self.db, report, verify_sha256=True)
        source.write_bytes(damaged)
        with self.assertRaisesRegex(ValueError, 'source differs'):
            verify_receipt(self.db, report, verify_sha256=True, source=source)
        self.assertEqual(sealed.read_bytes(), damaged)
        source.write_bytes(original)
        self.assertTrue(verify_receipt(self.db, report, verify_sha256=True, source=source)['restored'])
        self.assertEqual(sealed.read_bytes(), original)
        sealed.unlink()
        self.assertTrue(verify_receipt(self.db, report, source=source)['restored'])
        self.assertTrue(self.window(1, 1)['available'])


if __name__ == '__main__':
    unittest.main()
