"""Offline tests for register observation pairing and the saved-artifact CLI."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cli import write
from infer import infer_rules
from probe import compile_plan, digest, normalize_probe_capture, probe_capability_gap
from test_d2_composition import BINARY_ID, register_router, run_d2
from v2_feedback_bridge import issue_for
from v2_stage_policy import decide_issue
from validation import validate


ROOT = Path(__file__).resolve().parent


def scenario(register='w19', compare='w23', base=0x1940):
    # An immediate exit compare exercises the operand contract without a second register.
    return register_router(register, compare, base=base, changes={
        'check_exit': (f'cmp {register}, #0x53', 'b.eq #{done}'),
        'second': ('sub w0, w0, #3', f'mov {register}, #0x53', 'b #{shared_return}'),
    })


def offset(value, delta):
    return hex(int(value, 16) + delta)


def value(number):
    return {'width': 32, 'hex': f'0x{number:08x}'}


def raw_events(sample, plan, names=None, *, register='w19', compare='w23',
               window_sources=None, event_state=None):
    """Describe runtime execution independently of the plan's probe-site list."""
    _, cfg, _, labels = sample
    addresses = {name: {'module': 'fixture', 'module_offset': address}
                 for name, address in labels.items()}
    ends = {block['start']: {'module': 'fixture', 'module_offset': block['end_exclusive']}
            for block in cfg['blocks']}
    states = {'entry': (4, 0x30053), 'first': (24, 0x70053), 'second': (4, 0x53)}
    comparands = {'hub': (8, 0x30053), 'check_second': (8, 0x70053), 'check_exit': (0, None)}
    events = [{'type': 'enter', 'module': 'fixture'}]
    if window_sources is not None:
        events[0]['window_sources'] = [labels[name] for name in window_sources]
    counts = {}
    state = event_state
    for name in names or ('entry hub first shared_return hub check_second second shared_return '
                         'hub check_second check_exit done').split():
        block = labels[name]
        events.append({'type': 'block', 'start': addresses[name], 'end_exclusive': ends[block]})
        if name in states:
            displacement, state = states[name]
            counts[name] = counts.get(name, 0) + 1
            events.append({'type': 'probe', 'role': 'state_write', 'phase': 'after',
                           'block': block, 'source_block': block, 'source_ordinal': counts[name],
                           'site': offset(block, displacement), 'values': {register: value(state)}})
        if name in comparands:
            displacement, other = comparands[name]
            operands = {register: value(state)}
            if other is not None:
                operands[compare] = value(other)
            events.append({'type': 'probe', 'role': 'dispatcher_read', 'phase': 'before',
                           'block': block, 'source_block': None, 'site': offset(block, displacement),
                           'values': operands})
    events.append({'type': 'leave'})
    identity = {'plan_id': plan['plan_id'], 'run_id': 'register-fixture', 'thread_id': 5, 'invocation_id': 1}
    return [dict(identity, **event) for event in events]


def write_capture(path, events):
    path.write_text(''.join(json.dumps(dict(event, event_index=event.get('event_index', index))) + '\n'
                            for index, event in enumerate(events, 1)), encoding='utf-8')


class D3RegisterTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        self.capture = self.output / 'capture.jsonl'
        self.sample = scenario()
        self.instructions, self.cfg, self.trace, self.labels = self.sample
        self.structure, self.probes = run_d2(self.sample)
        self.plan = compile_plan(self.instructions, self.cfg, self.structure, self.probes, BINARY_ID)
        self.events = raw_events(self.sample, self.plan)

    def observed(self, events, *, register_paths=None):
        write_capture(self.capture, events)
        result = normalize_probe_capture(self.capture, BINARY_ID, self.plan, self.structure, self.cfg,
                                         register_paths=register_paths)
        validate('transition_observations', result, BINARY_ID)
        return result

    def event(self, events, role, block):
        return next(row for row in events if row.get('role') == role and row.get('block') == self.labels[block])

    def record(self, observed, block='first'):
        return next(row for row in observed['records'] if row['origin']['source_block'] == self.labels[block])

    def test_plan_samples_relocated_live_definitions_and_operands(self):
        for register, compare, base in [('w19', 'w23', 0x1940), ('w8', 'w12', 0x4ae0)]:
            with self.subTest(register=register, base=base):
                sample = scenario(register, compare, base)
                instructions, cfg, _, labels = sample
                structure, probes = run_d2(sample)
                self.assertIsNone(probe_capability_gap(structure))
                plan = compile_plan(instructions, cfg, structure, probes, BINARY_ID)
                validate('compiled_probe_plan', plan, BINARY_ID)
                self.assertEqual(plan['strategy'], 'register_v1')
                self.assertFalse(plan['unsupported'])
                source = next(row for row in plan['sources'] if row['source_block'] == labels['first'])
                self.assertEqual(source['transfer_site'], offset(labels['first'], 24))
                self.assertEqual(source['path'], [labels[key] for key in ('first', 'shared_return', 'hub')])
                write_point = next(row for row in plan['probes'] if row['site'] == source['transfer_site'])
                self.assertEqual((write_point['role'], write_point['phase'], write_point['registers']),
                                 ('state_write', 'after', [register]))
                self.assertNotIn(offset(labels['first'], 16), {row['site'] for row in plan['probes']})
                reads = {row['block']: row for row in plan['probes'] if row['role'] == 'dispatcher_read'}
                self.assertEqual(set(reads), {labels[key] for key in ('hub', 'check_second', 'check_exit')})
                self.assertEqual(set(reads[labels['hub']]['registers']), {register, compare})
                self.assertEqual(reads[labels['check_exit']]['registers'], [register])
                self.assertEqual(reads[labels['check_exit']]['site'], labels['check_exit'])

    def test_pairs_write_reads_and_observed_execution_target(self):
        paths = {}
        result = self.observed(self.events, register_paths=paths)
        self.assertEqual(len(result['records']), 3)
        first = self.record(result)
        self.assertTrue(first['quality']['complete'], first['quality'])
        self.assertEqual(first['transfer']['phase'], 'after')
        self.assertEqual(first['transfer']['value'], value(0x70053))
        self.assertEqual(first['route']['immediate_successor'], self.labels['shared_return'])
        self.assertEqual(first['route']['eventual_target'], self.labels['second'])
        self.assertEqual(first['route']['target_status'], 'observed_candidate_boundary')
        reads = first['route']['dispatch_reads']
        self.assertEqual([row['phase'] for row in reads], ['before', 'before'])
        self.assertEqual([row['values']['w23'] for row in reads], [value(0x30053), value(0x70053)])
        self.assertEqual([row['value'] for row in reads], [value(0x70053)] * 2)
        second = self.record(result, 'second')
        self.assertTrue(second['quality']['complete'], second['quality'])
        self.assertEqual(second['route']['eventual_target'], self.labels['done'])
        self.assertEqual(second['route']['dispatch_reads'][-1]['values'], {'w19': value(0x53)})
        rules, unresolved = infer_rules(self.instructions, self.cfg, self.structure, result, BINARY_ID,
                                        register_paths=paths)
        self.assertEqual(unresolved['unresolved'], [])
        source = next(rule for rule in rules['rules'] if rule['source_block'] == self.labels['first'])
        self.assertEqual(source['writer_path'], [self.labels[n] for n in ('first', 'shared_return', 'hub')])
        alternative, = source['alternatives']
        self.assertEqual(alternative['status'], 'observed_and_static_proven')
        self.assertEqual(alternative['observation_ids'], [first['id']])
        self.assertEqual(alternative['route_path'], [self.labels[n] for n in ('hub', 'check_second', 'second')])
        self.assertEqual([fact['values'] for fact in alternative['comparison_facts']],
                         [read['values'] for read in reads])

    def test_focused_window_does_not_pair_reads_outside_the_origin(self):
        events = raw_events(self.sample, self.plan, 'first shared_return hub check_second second'.split(),
                            window_sources=['first'])
        events = [row for row in events if row.get('source_block') != self.labels['second']]
        result = self.observed(events)
        self.assertEqual(len(result['records']), 1)
        first, = result['records']
        self.assertEqual(first['origin']['source_block'], self.labels['first'])
        self.assertTrue(first['quality']['complete'], first['quality'])

    def test_missing_instruction_at_function_entry_preserves_observed_returns(self):
        sample = register_router('w14', 'w23', base=0x47260, changes={
            'entry': ('mov w14, #0x30000', 'b #{hub}'),
            'hub': ('mov w23, #0', 'movk w23, #3, lsl #16', 'cmp w14, w23', 'b.eq #{first}'),
            'check_exit': ('cmp w14, #0x53', 'b.eq #{done}'),
            'second': ('sub w0, w0, #3', 'mov w14, #0x53', 'b #{shared_return}'),
        })
        instructions, cfg, _, labels = sample
        structure, probes = run_d2(sample)
        plan = compile_plan(instructions, cfg, structure, probes, BINARY_ID)
        entry_site = next(row['transfer_site'] for row in plan['sources'] if row['entry'])
        self.assertEqual(entry_site, labels['entry'])
        events = raw_events(sample, plan, 'hub first shared_return hub check_second second shared_return '
                            'hub check_second check_exit done'.split(),
                            register='w14', event_state=0x30000)
        for event in events:
            if event.get('role') == 'dispatcher_read' and event['block'] == labels['hub']:
                event['values']['w23'] = value(0x30000)
        # Tracing may start in a Frida trampoline before reporting a target-module block.
        trampoline = dict(events[1], start={'absolute': '0x9000'}, end_exclusive={'absolute': '0x9004'})
        full_window = [events[0], trampoline, *events[1:]]
        repeated = [dict(event, invocation_id=invocation, event_index=index)
                    for invocation in range(1, 6) for index, event in enumerate(full_window, 1)]
        write_capture(self.capture, repeated)
        observed = normalize_probe_capture(self.capture, BINARY_ID, plan, structure, cfg)
        validate('transition_observations', observed, BINARY_ID)
        complete = [row for row in observed['records'] if row['quality']['complete']]
        self.assertEqual(len(complete), 10)
        self.assertEqual({(row['origin']['source_block'], row['route']['eventual_target']) for row in complete},
                         {(labels['first'], labels['second']), (labels['second'], labels['done'])})
        entry_records = [row for row in observed['records'] if row['origin']['source_block'] == labels['entry']]
        self.assertEqual(len(entry_records), 5)
        for row in entry_records:
            self.assertFalse(row['quality']['complete'])
            self.assertIn('required_entry_state_write', row['quality']['missing'])
            self.assertIsNone(row['origin']['block_event_ref'])
            self.assertTrue(row['origin']['invocation_event_ref'].startswith('enter:'))
            self.assertIsNone(row['transfer']['value'])
            self.assertIsNone(row['route']['eventual_target'])

        for artifact, data in {
            'binary_manifest': {'sha256': BINARY_ID, 'filename': 'w14-fixture.so'},
            'instruction_table': instructions,
            'static_cfg': cfg,
            'structure_candidates': structure,
            'probe_plan': probes,
            'compiled_probe_plan': plan,
            'transition_observations': observed,
        }.items():
            write(self.output, artifact, BINARY_ID, data)
        for stage in (3, 4):
            with self.subTest(stage=stage):
                issue = issue_for(self.output, stage)
                recovery = decide_issue(issue)
                self.assertEqual(recovery['action'], 'recollect')
                self.assertEqual(recovery['earliest_stage'], 3)
                self.assertEqual(recovery['root_cause'], 'entry_write_unobserved')
                self.assertEqual(recovery['sources'], [labels['entry']])
                evidence = issue['evidence']['d3:entry_write']
                self.assertEqual((evidence['missing_count'], evidence['complete_count']), (5, 10))

        # Stalker can still resume at the branch immediately after the entry write.
        resumption = dict(events[1],
                          start={'module': 'fixture', 'module_offset': offset(entry_site, 4)},
                          end_exclusive={'module': 'fixture', 'module_offset': labels['hub']})
        write_capture(self.capture, [events[0], resumption, *events[1:]])
        resumed = normalize_probe_capture(self.capture, BINARY_ID, plan, structure, cfg)
        validate('transition_observations', resumed, BINARY_ID)
        resumed_entry = next(row for row in resumed['records'] if row['origin']['source_block'] == labels['entry'])
        self.assertTrue(resumed_entry['origin']['block_event_ref'].startswith('block:'))
        self.assertIn('required_entry_state_write', resumed_entry['quality']['missing'])
        self.assertIsNone(resumed_entry['transfer']['value'])

        # Focused data deliberately excludes the function entry and contains only selected windows.
        focused = [dict(events[0], window_sources=[labels['first'], labels['second']]), *events[3:]]
        write_capture(self.capture, focused)
        observed = normalize_probe_capture(self.capture, BINARY_ID, plan, structure, cfg)
        validate('transition_observations', observed, BINARY_ID)
        self.assertEqual(len(observed['records']), 2)
        self.assertTrue(all(row['quality']['complete'] for row in observed['records']))
        write(self.output, 'transition_observations', BINARY_ID, observed)
        self.assertIsNone(issue_for(self.output, 3))

    def test_per_block_samples_survive_stalker_segmentation(self):
        events = deepcopy(self.events)
        first_read = self.event(events, 'dispatcher_read', 'check_second')
        block = events[events.index(first_read) - 1]
        continuation = dict(block, start=dict(block['start'], module_offset=first_read['site']))
        block['end_exclusive'] = continuation['start']
        events.insert(events.index(first_read), continuation)
        first = self.record(self.observed(events))
        self.assertTrue(first['quality']['complete'], first['quality'])
        self.assertEqual(first['route']['eventual_target'], self.labels['second'])

    def test_recoverable_capture_faults_never_complete_the_window(self):
        def remove_write(events):
            events.remove(self.event(events, 'state_write', 'first'))

        def remove_comparison_operand(events):
            self.event(events, 'dispatcher_read', 'check_second')['values'].pop('w23')

        def remove_local_read(events):
            events.remove(self.event(events, 'dispatcher_read', 'check_second'))

        def move_read_outside_block(events):
            read = self.event(events, 'dispatcher_read', 'check_second')
            events.remove(read)
            events.insert(next(i for i, row in enumerate(events) if row.get('start', {}).get(
                'module_offset') == self.labels['check_second']), read)

        def wrong_occurrence(events):
            self.event(events, 'state_write', 'first')['source_ordinal'] += 1

        def wrong_carrier_value(events):
            self.event(events, 'state_write', 'first')['values']['w19'] = value(0x12)

        def wrong_compare_value(events):
            self.event(events, 'dispatcher_read', 'check_second')['values']['w23'] = value(0x53)

        def foreign_compare(events):
            site = self.event(events, 'dispatcher_read', 'check_second')
            events[events.index(site) - 1]['start']['module'] = 'other'

        def missing_compare_span(events):
            site = self.event(events, 'dispatcher_read', 'check_second')
            events[events.index(site) - 1].pop('end_exclusive')

        def capture_error(events):
            at = events.index(self.event(events, 'state_write', 'first')) + 1
            identity = {key: events[0][key] for key in ('plan_id', 'run_id', 'thread_id', 'invocation_id')}
            events.insert(at, dict(identity, type='error', reason='injected fixture failure'))

        def event_gap(events):
            for index, event in enumerate(events, 2):
                event['event_index'] = index

        faults = (
            (remove_write, 'state_write_probe'),
            (remove_comparison_operand, 'dispatcher_read_value'),
            (remove_local_read, 'dispatcher_read_probe'),
            (move_read_outside_block, 'dispatcher_read_probe'),
            (wrong_occurrence, 'state_write_probe'),
            (wrong_carrier_value, 'dispatcher_read_mismatch'),
            (wrong_compare_value, 'dispatcher_branch_mismatch'),
            (foreign_compare, 'eventual_target'),
            (missing_compare_span, 'eventual_target'),
            (capture_error, 'capture_error'),
            (event_gap, 'event_index_gap'),
        )
        for damage, reason in faults:
            with self.subTest(fault=damage.__name__):
                events = deepcopy(self.events)
                damage(events)
                first = self.record(self.observed(events))
                self.assertFalse(first['quality']['complete'], first)
                self.assertIn(reason, first['quality']['missing'])

    def test_rejects_a_probe_with_the_wrong_phase(self):
        events = deepcopy(self.events)
        self.event(events, 'state_write', 'first')['phase'] = 'before'
        write_capture(self.capture, events)
        with self.assertRaisesRegex(ValueError, 'probe does not match plan'):
            normalize_probe_capture(self.capture, BINARY_ID, self.plan, self.structure, self.cfg)

    def test_new_target_visit_invalidates_preceding_wrapper_samples(self):
        events = deepcopy(self.events)
        events[-1].update(type='truncated', reason='runner_wrapper_contract',
                          last_reliable_event_index=len(events) - 1)
        observed = self.observed(events)
        self.assertEqual(len(observed['records']), 3)
        for record in observed['records']:
            self.assertFalse(record['quality']['complete'])
            self.assertIn('capture_truncated', record['quality']['missing'])
        self.assertIn('runner_wrapper_contract', {row['reason'] for row in observed['diagnostics']})

    def test_plan_hash_and_structural_tampering(self):
        plan = deepcopy(self.plan)
        write_point = next(row for row in plan['probes'] if row['role'] == 'state_write')
        write_point['phase'] = 'before'
        with self.assertRaisesRegex(ValueError, 'plan content hash'):
            validate('compiled_probe_plan', plan, BINARY_ID)
        plan['plan_id'] = digest({key: part for key, part in plan.items() if key != 'plan_id'})
        with self.assertRaises(ValueError):
            validate('compiled_probe_plan', plan, BINARY_ID)

    def test_rejects_capture_from_another_plan(self):
        events = [dict(row, plan_id='0' * 64) for row in self.events]
        write_capture(self.capture, events)
        with self.assertRaisesRegex(ValueError, 'plan_id'):
            normalize_probe_capture(self.capture, BINARY_ID, self.plan, self.structure, self.cfg)

    def test_rejects_rehashed_plan_without_required_comparison(self):
        plan = deepcopy(self.plan)
        plan['probes'] = [row for row in plan['probes'] if row['block'] != self.labels['check_second']]
        plan['plan_id'] = digest({key: part for key, part in plan.items() if key != 'plan_id'})
        events = [dict(row, plan_id=plan['plan_id']) for row in self.events
                  if row.get('block') != self.labels['check_second']]
        write_capture(self.capture, events)
        with self.assertRaises(ValueError):
            normalize_probe_capture(self.capture, BINARY_ID, plan, self.structure, self.cfg)

    def test_rejects_observation_with_inconsistent_register_sample(self):
        observed = self.observed(self.events)
        first = self.record(observed)
        first['transfer']['value'] = value(0x12)
        with self.assertRaisesRegex(ValueError, 'corroborating register observations'):
            validate('transition_observations', observed, BINARY_ID)

    def test_d4_checks_noncarrier_operand_even_when_branch_result_is_unchanged(self):
        paths = {}
        observed = self.observed(self.events, register_paths=paths)
        first = self.record(observed)
        first['route']['dispatch_reads'][0]['values']['w23'] = value(0x10053)
        rules, gaps = infer_rules(self.instructions, self.cfg, self.structure, observed, BINARY_ID,
                                 register_paths=paths)
        source = next(rule for rule in rules['rules'] if rule['source_block'] == self.labels['first'])
        alternative, = source['alternatives']
        self.assertEqual(alternative['status'], 'contradicted')
        self.assertEqual(alternative['comparison_facts'][0]['values']['w23'], value(0x30053))
        self.assertEqual(gaps['unresolved'], [{'source_block': self.labels['first'],
                                               'observation_id': first['id'],
                                               'reason': 'dispatcher_read_mismatch'}])

    def test_d4_requires_matching_canonical_capture_path(self):
        paths = {}
        observed = self.observed(self.events, register_paths=paths)
        first = self.record(observed)
        identity = first['id']
        original = paths.pop(identity)
        self.assertEqual(original, [self.labels[name] for name in
                                    ('first', 'shared_return', 'hub', 'check_second', 'second')])
        _, gaps = infer_rules(self.instructions, self.cfg, self.structure, observed, BINARY_ID,
                              register_paths=paths)
        self.assertEqual(gaps['unresolved'], [{'source_block': self.labels['first'],
                                               'observation_id': identity,
                                               'reason': 'unverified_observation_path'}])
        paths[identity] = [*original[:1], self.labels['miss'], *original[2:]]
        rules, gaps = infer_rules(self.instructions, self.cfg, self.structure, observed, BINARY_ID,
                                 register_paths=paths)
        source = next(rule for rule in rules['rules'] if rule['source_block'] == self.labels['first'])
        self.assertEqual(source['alternatives'][0]['status'], 'contradicted')
        self.assertEqual(gaps['unresolved'], [{'source_block': self.labels['first'],
                                               'observation_id': identity,
                                               'reason': 'observation_conflict'}])

    def test_cli_saved_artifacts_from_discover_through_register_d4_handoff(self):
        for artifact, data in {
            'binary_manifest': {'sha256': BINARY_ID, 'filename': 'register-fixture.so'},
            'instruction_table': self.instructions,
            'static_cfg': self.cfg,
            'raw_trace': self.trace,
        }.items():
            write(self.output, artifact, BINARY_ID, data)

        def run(command, *args, succeeds=True):
            result = subprocess.run([sys.executable, str(ROOT / 'cli.py'), command,
                                     '--output', str(self.output), *map(str, args)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)
            return result

        def data(artifact):
            return json.loads((self.output / (artifact + '.json')).read_text(encoding='utf-8'))['data']

        run('discover')
        run('plan-probes')
        self.assertEqual(data('compiled_probe_plan'), self.plan)
        before_capture = decide_issue(issue_for(self.output, 3))
        self.assertEqual(before_capture['action'], 'recollect')
        self.assertEqual(before_capture['root_cause'], 'probe_capture_required')
        write_capture(self.capture, self.events)
        run('import-probes', '--capture', self.capture)
        run('check', '--artifact', 'transition_observations')
        run('stage', '--from-stage', 3)
        self.assertTrue(self.record(data('transition_observations'))['quality']['complete'])
        self.assertIsNone(issue_for(self.output, 3))
        run('infer')
        run('stage', '--from-stage', 4)
        self.assertEqual(data('transition_rules')['strategy'], 'register_v1')
        self.assertEqual(data('unresolved_rules')['unresolved'], [])
        self.assertIsNone(issue_for(self.output, 4))

        observed = data('transition_observations')
        tampered = deepcopy(observed)
        self.record(tampered)['route']['eventual_target'] = self.labels['miss']
        write(self.output, 'transition_observations', BINARY_ID, tampered)
        result = run('infer', succeeds=False)
        self.assertIn('D3 register observations differ from the recorded capture', result.stderr)
        result = run('stage', '--from-stage', 3, succeeds=False)
        self.assertRegex(result.stderr, r'(?i)observation|capture')
        write(self.output, 'transition_observations', BINARY_ID, observed)

        original = self.capture.read_bytes()
        self.capture.write_bytes(original + b'\n')
        result = run('infer', succeeds=False)
        self.assertIn('D3 register observations differ from the recorded capture', result.stderr)
        self.capture.write_bytes(original)

        cfg = deepcopy(self.cfg)
        cfg['blocks'][0]['evidence'].append('fixture:changed')
        write(self.output, 'static_cfg', BINARY_ID, cfg)
        result = run('stage', '--from-stage', 3, succeeds=False)
        self.assertRegex(result.stderr, r'(?i)cfg|control.flow')


if __name__ == '__main__':
    unittest.main()
