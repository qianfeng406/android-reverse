"""Offline D2 regressions with small, independently specified AArch64 CFGs."""
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from cli import legacy
from d2_rules import RECIPES, REGISTER_RECIPE, STACK_RECIPE, check_recipe
from discover import discover
from probe import compile_plan, selected_structure_id
from static_export import build_cfg, export
from validation import validate


BINARY_ID = '5' * 64
LESSON = Path(__file__).parent / 'tests/fixtures/lesson_score'


def fixture(blocks, walks, *, base=0x240):
    """Resolve symbolic branch labels, build the real static CFG and make raw block events."""
    labels = {}
    cursor = base
    for name, lines in blocks.items():
        labels[name] = hex(cursor)
        cursor += 4 * len(lines)
    rows = []
    for lines in blocks.values():
        for line in lines:
            mnemonic, _, operands = line.format(**labels).partition(' ')
            address = hex(base + 4 * len(rows))
            rows.append({'module_offset': address, 'mnemonic': mnemonic, 'operands': operands,
                         'evidence': ['fixture:' + address], 'bytes': '00000000'})
    static = {'function': 'synthetic_d2', 'source_sha256': 'fixture'}
    runs = []
    for invocation, walk in enumerate(walks, 1):
        events = [{'type': 'block', 'event_index': index, 'evidence': ['fixture-event:' + str(index)],
                   'start': {'module_offset': labels[name], 'binary_id': BINARY_ID}}
                  for index, name in enumerate(walk.split(), 1)]
        runs.append({'run_id': 'synthetic', 'thread_id': 1, 'invocation_id': invocation,
                     'input': invocation, 'return_value': 0, 'events': events})
    return (dict(static, instructions=rows), dict(static, blocks=build_cfg(rows)),
            {'runs': runs, 'missing_fields': []}, labels)


def register_router(register='w17', compare='w22', *, base=0x240, changes=None, walks=None):
    # All three states have identical low halves, so ignoring MOVK cannot distinguish their routes.
    def state(reg, high):
        return (f'mov {reg}, #0x53', f'movk {reg}, #{high}, lsl #16')

    blocks = {
        'entry': (*state(register, 3), 'b #{hub}'),
        'hub': (*state(compare, 3), f'cmp {register}, {compare}', 'b.eq #{first}'),
        'check_second': (*state(compare, 7), f'cmp {register}, {compare}', 'b.eq #{second}'),
        'check_exit': (*state(compare, 9), f'cmp {register}, {compare}', 'b.eq #{done}'),
        'miss': ('ret',),
        'first': ('add w0, w0, #11', 'str w0, [x1]', *state(compare, 11),
                  f'mov {register}, #0x12', *state(register, 7), 'b #{shared_return}'),
        'second': ('sub w0, w0, #3', *state(compare, 13), *state(register, 9), 'b #{shared_return}'),
        'shared_return': ('b #{hub}',),
        'done': ('ret',),
    }
    blocks.update(changes or {})
    if walks is None:
        walks = ['entry hub first shared_return hub check_second second shared_return hub '
                 'check_second check_exit done']
    return fixture(blocks, walks, base=base)


def counting_loop():
    return fixture({'entry': ('mov w5, #0', 'b #{head}'),
                    'head': ('cmp w5, #8', 'b.ge #{done}'),
                    'choose': ('tst w5, #1', 'b.eq #{even}'),
                    'odd': ('add w5, w5, #1', 'b #{head}'),
                    'even': ('add w5, w5, #1', 'b #{head}'),
                    'done': ('ret',)},
                   ['entry ' + 'head choose even head choose odd ' * 4 + 'head done'])


def stack_router(*, before_compare=(), before_branch=()):
    return fixture({'entry': ('mov w7, #1', 'str w7, [sp, #0xc]', 'b #{head}'),
                    'head': ('ldr w6, [sp, #0xc]', *before_compare, 'cmp w6, #1',
                             *before_branch, 'b.eq #{work}'),
                    'done': ('ret',),
                    'work': ('add w0, w0, #1', 'mov w7, #2', 'mov w8, #3', 'cmp w0, #0',
                             'csel w7, w7, w8, ne', 'str w7, [sp, #0xc]', 'b #{head}')},
                   ['entry head work head done'])


def mirrored_router():
    def values(high):
        return ('mov w17, #0x53', f'movk w17, #{high}, lsl #16',
                'mov w18, #0x53', f'movk w18, #{high}, lsl #16')

    def check(register, high, branch):
        return ('mov w22, #0x53', f'movk w22, #{high}, lsl #16', f'cmp {register}, w22', branch)

    blocks = {'entry': (*values(3), 'b #{head}'),
              'head': ('cmp w17, w18', 'b.eq #{check_first}'),
              'mismatch': ('ret',),
              'check_first': check('w17', 3, 'b.ne #{check_next}'),
              'confirm_first': check('w18', 3, 'b.eq #{first}'),
              'check_next': check('w17', 7, 'b.ne #{check_exit}'),
              'confirm_second': check('w18', 7, 'b.eq #{second}'),
              'check_exit': check('w17', 9, 'b.ne #{miss}'),
              'confirm_exit': check('w18', 9, 'b.eq #{done}'),
              'miss': ('ret',),
              'first': (*values(7), 'b #{head}'),
              'second': (*values(9), 'b #{head}'),
              'done': ('ret',)}
    return fixture(blocks, ['entry head check_first confirm_first first '
                            'head check_first check_next confirm_second second '
                            'head check_first check_next check_exit confirm_exit done'])


def run_d2(sample, **kwargs):
    instructions, cfg, trace, _ = sample
    return discover(instructions, cfg, trace, binary_id=BINARY_ID, **kwargs)


def lesson_sample():
    binary = LESSON / 'libflatten_fla_android.so'
    instructions, cfg = export(LESSON / 'lesson_score_trace_disasm.txt', BINARY_ID, 'lesson_score', binary)
    trace = legacy(LESSON / 'lesson_score_trace_raw.log', BINARY_ID)
    return instructions, cfg, trace, {}


class D2CompositionTest(unittest.TestCase):
    def test_recipe_rejects_a_stack_write_rule_with_a_register_carrier(self):
        register = RECIPES[REGISTER_RECIPE]
        stack = RECIPES[STACK_RECIPE]
        mismatched = (*register[:2], stack[2], *register[3:])
        with self.assertRaisesRegex(ValueError, 'fact dependencies'):
            check_recipe(mismatched)

    def test_replacing_a_compatible_evaluator_changes_the_binding_on_the_same_facts(self):
        sample = register_router()
        baseline, _ = run_d2(sample)
        hub = baseline['selected_candidate']
        self.assertIsNotNone(hub)
        baseline_binding = next(row for row in baseline['d2_composition']['bindings']
                                if row['hub'] == hub and row['status'] == 'supported')
        rules = RECIPES[REGISTER_RECIPE]
        original = rules[-1]
        calls = []

        def reject_region(facts, dependencies):
            calls.append((facts.hub, facts.carrier.record(), set(dependencies)))
            return 'refuted', 'synthetic_counterexample', ['block:' + facts.hub]

        revised = (*rules[:-1], replace(original, evaluate=reject_region))
        check_recipe(revised)
        with patch.dict(RECIPES, {REGISTER_RECIPE: revised}):
            changed, plan = run_d2(sample)
        self.assertIn((hub, baseline_binding['carrier'], set(original.inputs)), calls)
        self.assertIsNone(changed['selected_candidate'])
        self.assertFalse(plan['probes'])
        changed_binding = next(row for row in changed['d2_composition']['bindings']
                               if row['hub'] == hub and row['carrier'] == baseline_binding['carrier'])
        self.assertEqual(changed_binding['roles']['F']['reason'], 'synthetic_counterexample')
        for role in 'ABCDE':
            self.assertEqual(changed_binding['roles'][role], baseline_binding['roles'][role])
        for field in ('writer_points', 'comparison_points', 'observation_windows'):
            self.assertEqual(changed_binding[field], baseline_binding[field])

    def test_register_roles_bind_relocated_state_across_shared_return(self):
        for register, compare, base in [('w17', 'w22', 0x240), ('w19', 'w23', 0x1940)]:
            with self.subTest(carrier=register, base=hex(base)):
                sample = register_router(register, compare, base=base)
                instructions, cfg, trace, labels = sample
                structure, plan = run_d2(sample)
                validate('structure_candidates', structure, BINARY_ID)
                validate('probe_plan', plan, BINARY_ID)
                self.assertIsNotNone(structure['selected_candidate'])
                selected = next(row for row in structure['candidates']
                                if row['hub'] == structure['selected_candidate'])
                self.assertEqual(selected['state_carrier'],
                                 {'kind': 'register', 'register': register, 'width': 32})
                self.assertEqual(selected['status'], 'hypothesis')
                self.assertTrue({labels['first'], labels['second']} <= set(selected['state_writers']))
                self.assertTrue({labels['hub'], labels['check_second']} <= set(selected['comparison_blocks']))
                self.assertEqual(plan['candidate_hub'], selected['hub'])
                self.assertFalse(plan['probes'])
                binding = next(row for row in structure['d2_composition']['bindings']
                               if row['hub'] == selected['hub'] and row['carrier'] == selected['state_carrier'])
                self.assertEqual(set(binding['roles']), set('ABCDEF'))
                self.assertTrue(all(role['status'] == 'satisfied' for role in binding['roles'].values()))
                windows = {window['source']: window for window in binding['observation_windows']}
                self.assertEqual(windows[labels['first']]['observed_execution_entry'], labels['second'])
                self.assertEqual(windows[labels['second']]['observed_execution_entry'], labels['done'])
                writers = {row['block']: row for row in binding['writer_points']}
                for source, constant in [('first', 0x70053), ('second', 0x90053)]:
                    writer = writers[labels[source]]
                    self.assertEqual(writer['constant'], constant)
                    self.assertEqual(writer['path'], [labels[source], labels['shared_return'], labels['hub']])
                self.assertEqual(len(writers[labels['first']]['overwritten_definitions']), 1)
                allowed = ({'insn:' + row['module_offset'] for row in instructions['instructions']}
                           | {'block:' + row['start'] for row in cfg['blocks']}
                           | {f"trace:{run['run_id']}:{run['thread_id']}:{run['invocation_id']}:{event['event_index']}"
                              for run in trace['runs'] for event in run['events']})
                self.assertTrue(set(binding['evidence']) <= allowed)
                self.assertTrue(any(ref.startswith('trace:') for ref in binding['evidence']))
                for window in windows.values():
                    self.assertTrue(set(window['observed_route_evidence']) <= allowed)
                for role in binding['roles'].values():
                    self.assertTrue(role['evidence'])
                    self.assertTrue(set(role['evidence']) <= allowed)

    def test_stack_recipe_keeps_legacy_candidate_probe_and_plan_identity(self):
        sample = lesson_sample()
        instructions, cfg, _, _ = sample
        auto, auto_probes = run_d2(sample)
        stack, stack_probes = run_d2(sample, strategy=STACK_RECIPE)
        self.assertIsNotNone(stack['selected_candidate'])
        self.assertEqual(auto['selected_candidate'], stack['selected_candidate'])
        # Existing captures are linked to identities computed by the pre-composition implementation.
        legacy_structure_id = '726c820b990eb7960b947a016e8480f7d0ad50eb670de6ffbefe7a74d32ba545'
        legacy_plan_id = '2b25528e9e90ecc02e09d64cfd40fc13a349bf283f207bcfaf9ab2110f8b2b6a'
        self.assertEqual(selected_structure_id(auto, BINARY_ID), legacy_structure_id)
        self.assertEqual(selected_structure_id(stack, BINARY_ID), legacy_structure_id)
        self.assertEqual(auto_probes, stack_probes)
        auto_plan = compile_plan(instructions, cfg, auto, auto_probes, BINARY_ID)
        self.assertEqual(auto_plan['plan_id'], legacy_plan_id)
        self.assertEqual(auto_plan, compile_plan(instructions, cfg, stack, stack_probes, BINARY_ID))

    def test_refuting_a_stack_binding_clears_the_candidate_and_probes(self):
        sample = lesson_sample()
        baseline, baseline_plan = run_d2(sample, strategy=STACK_RECIPE)
        hub = baseline['selected_candidate']
        self.assertIsNotNone(hub)
        self.assertTrue(baseline_plan['probes'])
        rules = RECIPES[STACK_RECIPE]

        def reject_region(facts, dependencies):
            return 'refuted', 'synthetic_counterexample', ['block:' + facts.hub]

        revised = (*rules[:-1], replace(rules[-1], evaluate=reject_region))
        with patch.dict(RECIPES, {STACK_RECIPE: revised}):
            rejected, plan = run_d2(sample, strategy=STACK_RECIPE)
        self.assertIsNone(rejected['selected_candidate'])
        self.assertFalse(rejected['candidates'])
        self.assertIsNone(plan['candidate_hub'])
        self.assertFalse(plan['probes'])
        slot = baseline['candidates'][0]['state_slot']
        baseline_binding = next(row for row in baseline['d2_composition']['bindings']
                                if row['hub'] == hub and row['carrier']['slot'] == slot)
        binding = next(row for row in rejected['d2_composition']['bindings']
                       if row['hub'] == hub and row['carrier'] == baseline_binding['carrier'])
        self.assertEqual(binding['status'], 'refuted')
        self.assertEqual(binding['roles']['F']['reason'], 'synthetic_counterexample')
        for role in 'ABCDE':
            self.assertEqual(binding['roles'][role], baseline_binding['roles'][role])

    def test_stack_load_and_comparison_must_reach_the_branch(self):
        baseline, plan = run_d2(stack_router(), strategy=STACK_RECIPE)
        self.assertIsNotNone(baseline['selected_candidate'])
        self.assertTrue(plan['probes'])
        for changes in [{'before_compare': ('mov x6, x0',)}, {'before_branch': ('cmp w0, #1',)}]:
            with self.subTest(changes=changes):
                structure, plan = run_d2(stack_router(**changes), strategy=STACK_RECIPE)
                self.assertIsNone(structure['selected_candidate'])
                self.assertFalse(plan['probes'])
                binding, = structure['d2_composition']['bindings']
                self.assertEqual(binding['roles']['D']['status'], 'missing')

    def test_loop_with_two_returning_arithmetic_writers_is_rejected(self):
        structure, plan = run_d2(counting_loop())
        self.assertIsNone(structure['selected_candidate'])
        self.assertFalse(plan['probes'])

    def test_partial_movk_without_base_does_not_prove_writer_state(self):
        sample = register_router(changes={
            'first': ('add w0, w0, #11', 'movk w17, #7, lsl #16', 'b #{shared_return}'),
            'second': ('sub w0, w0, #3', 'movk w17, #9, lsl #16', 'b #{shared_return}'),
        })
        structure, _ = run_d2(sample)
        self.assertIsNone(structure['selected_candidate'])

    def test_return_evidence_cannot_join_different_invocations(self):
        sample = register_router(walks=['entry hub first shared_return',
                                        'hub check_second second shared_return',
                                        'hub check_second check_exit done'])
        structure, plan = run_d2(sample)
        self.assertIsNone(structure['selected_candidate'])
        self.assertFalse(plan['probes'])
        for binding in structure['d2_composition']['bindings']:
            self.assertFalse(binding['observation_windows'])

    def test_router_flags_clobber_and_writer_call_do_not_form_candidate(self):
        changes = [
            {'hub': ('mov w22, #0x53', 'movk w22, #3, lsl #16', 'cmp w17, w22',
                     'tst w0, #1', 'b.eq #{first}')},
            {'shared_return': ('bl #0x9000', 'b #{hub}')},
            {'first': ('mov w17, #0x53', 'movk w17, #7, lsl #16', 'svc #0', 'b #{shared_return}')},
        ]
        for edit in changes:
            with self.subTest(edit=edit):
                structure, _ = run_d2(register_router(changes=edit))
                self.assertIsNone(structure['selected_candidate'])

    def test_router_store_does_not_form_a_pure_route(self):
        structure, _ = run_d2(register_router(changes={
            'hub': ('str w0, [x1]', 'mov w22, #0x53', 'movk w22, #3, lsl #16', 'cmp w17, w22', 'b.eq #{first}'),
        }))
        self.assertIsNone(structure['selected_candidate'])

    def test_ordinary_state_machine_with_business_use_is_ambiguous(self):
        sample = register_router(changes={'done': ('str w17, [x1]', 'ret')})
        structure, plan = run_d2(sample)
        self.assertIsNone(structure['selected_candidate'])
        self.assertFalse(plan['probes'])
        _, _, _, labels = sample
        region = next(row for row in structure['d2_composition']['diagnostic_regions']
                      if row['hub'] == labels['hub'] and row['carrier']['register'] == 'w17')
        self.assertEqual(region['status'], 'ambiguous_routes')
        self.assertIn(labels['done'], region['side_effects'])

    def test_mirrored_carriers_do_not_break_an_evidence_tie(self):
        sample = mirrored_router()
        structure, plan = run_d2(sample)
        self.assertIsNone(structure['selected_candidate'])
        self.assertFalse(plan['probes'])
        _, _, _, labels = sample
        ambiguous = [row for row in structure['d2_composition']['diagnostic_regions']
                     if row['hub'] == labels['head'] and row['status'] == 'ambiguous_routes']
        self.assertEqual({row['carrier']['register'] for row in ambiguous}, {'w17', 'w18'})


if __name__ == '__main__':
    unittest.main()
