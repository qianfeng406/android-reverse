"""Adversarial proof boundaries for the register direct-edge pipeline."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile

from apply_verify import apply_plan
from arm64_patch import encode_b, encode_b_cond
from infer_register import RegisterProof
from plan_patch import plan_patches
from probe import digest
from static_export import build_cfg
from test_d2_composition import LESSON, fixture


def candidate(labels, writers, operands):
    hub = labels['hub']
    return {'hub': hub, 'dispatcher_blocks': [hub],
            'execution_entries': [labels['work'], labels['done']],
            'state_carrier': {'kind': 'register', 'register': 'w17', 'width': 32},
            'writer_points': [{'block': labels[name], 'path': [labels[name], hub],
                               'write_at': hex(int(labels[name], 16) + offset)}
                              for name, offset in writers],
            'comparison_points': [{'block': hub, 'compare_at': hub,
                                   'branch_at': hex(int(hub, 16) + 4),
                                   'condition': 'b.eq', 'operands': operands}]}


class RegisterProofBoundaries(unittest.TestCase):
    def test_comparison_operand_is_evaluated_after_each_writer(self):
        for redefinition, expected_target in [('mov w22, #2', 'work'), ('mov w22, w0', None)]:
            with self.subTest(redefinition=redefinition):
                rows, cfg, _, labels = fixture({
                    'entry': ('mov w22, #1', 'mov w17, #1', 'b #{hub}'),
                    'hub': ('cmp w17, w22', 'b.eq #{work}'),
                    'done': ('ret',),
                    'work': (redefinition, 'mov w17, #2', 'b #{hub}'),
                }, [])
                selected = candidate(labels, [('entry', 4), ('work', 4)], ['w17', 'w22'])
                proof = RegisterProof(rows, cfg, selected)
                self.assertEqual(proof.prove(labels['entry'])[2]['target_block'], labels['work'])
                if expected_target is None:
                    with self.assertRaisesRegex(ValueError, 'unknown_dispatcher_compare_operand'):
                        proof.prove(labels['work'])
                else:
                    result = proof.prove(labels['work'])[2]
                    self.assertEqual(result['target_block'], labels[expected_target])
                    self.assertEqual(result['comparison_facts'][0]['values']['w22']['hex'], '0x00000002')

    def test_movk_cannot_define_unwritten_bits(self):
        rows, cfg, _, labels = fixture({
            'entry': ('movk w17, #1, lsl #16', 'b #{hub}'),
            'hub': ('cmp w17, #1', 'b.eq #{work}'),
            'done': ('ret',),
            'work': ('mov w17, #2', 'b #{hub}'),
        }, [])
        selected = candidate(labels, [('entry', 0), ('work', 0)], ['w17', '#1'])
        with self.assertRaisesRegex(ValueError, 'unknown_final_register_state'):
            RegisterProof(rows, cfg, selected).prove(labels['entry'])

    def test_join_overwrites_entry_comparison_constant_on_one_path(self):
        rows, cfg, _, labels = fixture({
            'entry': ('mov w22, #1', 'mov w17, #1', 'b #{hub}'),
            'hub': ('cmp w17, w22', 'b.eq #{work}'),
            'done': ('ret',),
            'work': ('cbz w0, #{rewrite}',),
            'keep': ('b #{writer}',),
            'rewrite': ('mov w22, #2', 'b #{writer}'),
            'writer': ('mov w17, #2', 'b #{hub}'),
        }, [])
        selected = candidate(labels, [('entry', 4), ('writer', 0)], ['w17', 'w22'])
        proof = RegisterProof(rows, cfg, selected)
        self.assertEqual(proof.prove(labels['entry'])[2]['target_block'], labels['work'])
        with self.assertRaisesRegex(ValueError, 'unknown_dispatcher_compare_operand'):
            proof.prove(labels['writer'])


class RegisterRewriteBoundaries(unittest.TestCase):
    def plan(self, work_instruction):
        original = LESSON/'libflatten_fla_android.so'
        with original.open('rb') as stream:
            elf = ELFFile(stream)
            symbol = elf.get_section_by_name('.dynsym').get_symbol_by_name('lesson_score')[0]
            base = symbol['st_value']
            section = elf.get_section(symbol['st_shndx'])
            position = section['sh_offset'] + base - section['sh_addr']
        code = bytes.fromhex('31008052 3f060071 '                       # mov w17,#1; cmp w17,#1
                             + encode_b_cond(base + 8, base + 16, 'eq')
                             + ' c0035fd6 ' + work_instruction        # ret; business instruction
                             + ' 51008052 '                          # mov w17,#2
                             + encode_b(base + 24, base + 4))
        native = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        instructions = {'function': 'lesson_score', 'instructions': [
            {'module_offset': hex(insn.address), 'mnemonic': insn.mnemonic, 'operands': insn.op_str,
             'bytes': insn.bytes.hex()} for insn in native.disasm(code, base)]}
        cfg = {'function': 'lesson_score', 'blocks': build_cfg(instructions['instructions'])}
        labels = {name: hex(base + offset) for name, offset in
                  [('entry', 0), ('hub', 4), ('done', 12), ('work', 16)]}
        selected = candidate(labels, [('entry', 0), ('work', 4)], ['w17', '#1'])
        structure = {'selected_candidate': selected['hub'], 'candidates': [selected]}
        proof = RegisterProof(instructions, cfg, selected)
        rules = []
        for source in ('entry', 'work'):
            path, site, alternative = proof.prove(labels[source])
            rules.append({'source_block': labels[source], 'transfer_kind': 'state_write',
                          'writer_path': path, 'transfer_site': site, 'alternatives': [alternative],
                          'coverage': {'guards_disjoint': True, 'guards_exhaustive': True}})
        image = bytearray(original.read_bytes())
        image[position:position + len(code)] = code
        binary_id = hashlib.sha256(image).hexdigest()
        transition = {'binary_id': binary_id, 'function': 'lesson_score', 'plan_id': 'test', 'rules': rules,
                      'input_hashes': {'instruction_table': digest(instructions), 'static_cfg': digest(cfg),
                                       'structure_candidates': digest(structure)}}
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.binary = Path(directory.name)/'sample.so'
        self.patched = Path(directory.name)/'patched.so'
        self.binary.write_bytes(image)
        self.static = instructions, cfg, structure
        self.transition = transition
        plan = plan_patches(self.binary, *self.static, transition, {'unresolved': []}, binary_id)
        return plan, labels

    def apply(self, plan, transition_rules=None):
        return apply_plan(self.binary, plan, self.patched, *self.static, transition_rules=transition_rules)

    def test_live_flags_and_carrier_block_direct_entry(self):
        for word, live in [('0000811a', 'nzcv'), ('310000b9', 'x17')]:  # csel w0,w0,w1,eq; str w17,[x1]
            with self.subTest(live=live):
                plan, labels = self.plan(word)
                self.assertNotIn(labels['entry'], [entry['source_block'] for entry in plan['entries']])
                self.assertIn({'source_block': labels['entry'],
                               'reason': 'register_live_in:' + labels['work'] + ':' + live}, plan['unresolved'])

    def test_target_business_memory_write_is_preserved(self):
        plan, labels = self.plan('200000b9')  # str w0,[x1]
        self.assertEqual(plan['unresolved'], [])
        self.assertEqual({entry['source_block'] for entry in plan['entries']}, {labels['entry'], labels['work']})
        verified = self.apply(plan, self.transition)
        rewritten = {item['module_offset']: item for item in verified['patched_instruction_table']['instructions']}
        self.assertEqual(rewritten[labels['work']]['bytes'], '200000b9')
        self.assertEqual(rewritten[labels['work']]['mnemonic'], 'str')
        self.assertEqual(verified['static_checks']['reachable_dispatcher_blocks'], 0)

    def test_apply_rejects_missing_rule_evidence(self):
        plan, _ = self.plan('200000b9')
        with self.assertRaisesRegex(ValueError, 'requires matching transition rules'):
            self.apply(plan)
        self.assertFalse(self.patched.exists())

    def test_apply_rejects_corrupted_branch_with_valid_encoding(self):
        plan, labels = self.plan('200000b9')
        entry = next(entry for entry in plan['entries'] if entry['source_block'] == labels['entry'])
        entry['targets'] = [labels['done']]
        patch = entry['patches'][0]
        patch.update(target=labels['done'], new_bytes=encode_b(int(patch['site'], 16), int(labels['done'], 16)))
        with self.assertRaisesRegex(ValueError, 'differs from reproduced proof'):
            self.apply(plan, self.transition)
        self.assertFalse(self.patched.exists())
