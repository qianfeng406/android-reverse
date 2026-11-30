"""Static proof of constant AArch64 register transfers and comparison routes."""
from collections import defaultdict, deque
from dataclasses import dataclass
import re

from d2_rules import GPR, immediate, insn_ref, is_call, operands, ordered
from probe import REGISTER_STRATEGY, digest, selected_candidate
from register_probe import compare_result
from static_export import build_cfg, classify


FULL32 = (1 << 32) - 1
FULL64 = (1 << 64) - 1
MOVES = {'mov', 'movz', 'movn', 'movk'}
COMPARES = {'cmp', 'cmn', 'tst', 'subs', 'adds', 'ands'}
IGNORED = {'nop', 'bti'}
STORES = {'str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'stp', 'stnp'}
UNKNOWN_DESTINATION = {
    'add', 'sub', 'adr', 'adrp', 'and', 'orr', 'eor', 'bic', 'asr', 'lsl', 'lsr',
    'ror', 'mul', 'madd', 'msub', 'sdiv', 'udiv', 'mvn', 'neg', 'csel', 'csinc',
    'csinv', 'csneg', 'cset', 'csetm', 'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh',
    'ldrsw', 'ldur', 'ldurb', 'ldurh', 'ldursb', 'ldursh', 'ldursw', 'ldp', 'ldnp',
}
BRANCHES = {'b', 'cbz', 'cbnz', 'tbz', 'tbnz', 'ret'}
ZERO = {'wzr', 'xzr'}
WRITEBACK = re.compile(r'\]\s*[!,]')


def width(register):
    return 32 if register.startswith('w') else 64


def present(value, bits):
    return {'width': bits, 'hex': '0x%0*x' % (bits // 4, value)}


@dataclass(frozen=True)
class Bits:
    """Known register bits and the instructions establishing them."""
    mask: int = 0
    value: int = 0
    refs: frozenset = frozenset()

    def truncate(self, bits):
        mask = self.mask & ((1 << bits) - 1)
        return Bits(mask, self.value & mask, self.refs if mask else frozenset())

    def join(self, other):
        mask = self.mask & other.mask & ~(self.value ^ other.value)
        return Bits(mask, self.value & mask, self.refs | other.refs if mask else frozenset())


def constant(register, value, ref):
    mask = FULL32 if width(register) == 32 else FULL64
    return Bits(mask, value & mask, frozenset([ref]))


def read(registers, name):
    if name in ZERO:
        return Bits(FULL32 if width(name) == 32 else FULL64)
    if GPR.fullmatch(name):
        return registers.get(name[1:], Bits()).truncate(width(name))
    return Bits()


def write(registers, name, bits, ref):
    if not GPR.fullmatch(name):
        return
    if width(name) == 32:
        bits = Bits(bits.mask | (FULL64 ^ FULL32), bits.value, bits.refs | {ref})
    if bits.mask:
        registers[name[1:]] = bits
    else:
        registers.pop(name[1:], None)


def move(registers, op, args, ref):
    name = args[0]
    bits = width(name)
    literal = immediate(args[1]) if len(args) >= 2 else None
    if literal is None and op == 'mov' and len(args) == 2 and width(args[1]) == bits:
        incoming = read(registers, args[1])
        write(registers, name, Bits(incoming.mask, incoming.value, incoming.refs | {ref}), ref)
        return
    if op == 'mov':
        if literal is not None and len(args) == 2:
            write(registers, name, constant(name, literal, ref), ref)
            return
    elif literal is not None and 0 <= literal <= 0xffff:
        shift = 0
        if len(args) == 3 and args[2].startswith('lsl '):
            shift = immediate(args[2][4:].strip())
        if (len(args) in (2, 3) and (len(args) == 2 or args[2].startswith('lsl '))
                and shift in range(0, bits, 16)):
            value = literal << shift
            if op == 'movk':
                old = read(registers, name)
                mask = 0xffff << shift
                refs = old.refs if old.mask & ~mask else frozenset()
                write(registers, name, Bits(old.mask | mask, (old.value & ~mask) | value, refs | {ref}), ref)
            else:
                write(registers, name, constant(name, ~value if op == 'movn' else value, ref), ref)
            return
    write(registers, name, Bits(), ref)


def compare_operands(op, args):
    return args if op in ('cmp', 'cmn', 'tst') else args[1:]


def pure_compare(op, args):
    return op in COMPARES and (op in ('cmp', 'cmn', 'tst') or args[0] in ZERO)


def effect(registers, row, tracked):
    """Return whether the instruction may define the tracked register."""
    op, args, ref = row['mnemonic'], operands(row), insn_ref(row)
    if op in BRANCHES or op.startswith('b.') or op in IGNORED or pure_compare(op, args):
        return False
    if (is_call(op) or WRITEBACK.search(row['operands'])
            or op not in MOVES | UNKNOWN_DESTINATION | STORES | COMPARES):
        # Unknown effects include implicit destinations and writeback. Keeping
        # a constant across one would make it a claim about the instruction.
        registers.clear()
        return True
    if op in STORES:
        return False
    destinations = args[:2] if op in ('ldp', 'ldnp') else args[:1]
    if op in MOVES:
        move(registers, op, args, ref)
    else:
        for name in destinations:
            write(registers, name, Bits(), ref)
    return any(GPR.fullmatch(name) and name[1:] == tracked[1:] for name in destinations)


class RegisterProof:
    """Prove a writer and its route with function-entry reachable must-facts."""

    def __init__(self, instructions, cfg, candidate):
        rows = instructions['instructions']
        locations = [int(row['module_offset'], 16) for row in rows]
        if (not locations or locations[0] % 4
                or any(right - left != 4 for left, right in zip(locations, locations[1:]))):
            raise ValueError('incomplete_instruction_extent')
        extent = instructions.get('function_range')
        if extent and (int(extent['start'], 16) != locations[0]
                       or int(extent['end_exclusive'], 16) != locations[-1] + 4):
            raise ValueError('incomplete_instruction_extent')
        canonical = build_cfg(rows)
        fields = ('start', 'end_exclusive', 'successors')
        if [tuple(block[key] for key in fields) for block in canonical] != [
                tuple(block[key] for key in fields) for block in cfg['blocks']]:
            raise ValueError('cfg_instruction_mismatch')

        self.blocks = {block['start']: block for block in canonical}
        self.entry = canonical[0]['start']
        self.groups = defaultdict(list)
        owner = iter(canonical)
        block = next(owner)
        for row in rows:
            if int(row['module_offset'], 16) >= int(block['end_exclusive'], 16):
                block = next(owner)
            self.groups[block['start']].append(row)
        self.hub = candidate['hub']
        self.region = set(candidate['dispatcher_blocks'])
        self.entries = set(candidate['execution_entries'])
        self.register = candidate['state_carrier']['register']
        if (candidate['state_carrier'].get('width') != 32 or width(self.register) != 32
                or not GPR.fullmatch(self.register) or self.hub not in self.region
                or not self.region <= self.blocks.keys() or self.region & self.entries):
            raise ValueError('invalid_register_candidate')
        self.writers = defaultdict(list)
        for point in candidate['writer_points']:
            self.writers[point['block']].append(point)
        self.comparisons = defaultdict(list)
        for point in candidate['comparison_points']:
            self.comparisons[point['block']].append(point)
        self.incoming = self.reaching_values()

    def reaching_values(self):
        """A worklist over all CFG edges, including both arms of conditional edges."""
        incoming = {self.entry: {}}
        work = deque([self.entry])
        while work:
            node = work.popleft()
            registers = dict(incoming[node])
            for row in self.groups[node]:
                op, target = classify(row)
                if (op.startswith(('br', 'blr', 'bc.', 'eret', 'drps', 'retab', 'retaa'))
                        or (is_call(op) and target is not None and hex(target) in self.blocks)
                        or (op in {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'}
                            and target is None)
                        or (op.startswith('b.') and target is None)):
                    raise ValueError('unresolved_static_control_flow:' + row['module_offset'])
                effect(registers, row, self.register)
            for edge in self.blocks[node]['successors']:
                if not edge['in_function']:
                    continue
                successor = edge['target']
                previous = incoming.get(successor)
                if previous is None:
                    joined = dict(registers)
                else:
                    joined = {}
                    for reg in previous.keys() & registers.keys():
                        bits = previous[reg].join(registers[reg])
                        if bits.mask:
                            joined[reg] = bits
                if previous != joined:
                    incoming[successor] = joined
                    work.append(successor)
        return incoming

    def writer_state(self, source):
        if source not in self.incoming:
            raise ValueError('unreachable_state_writer')
        if len(self.writers[source]) != 1:
            raise ValueError('unsupported_writer_path')
        point = self.writers[source][0]
        path = point['path']
        if (len(path) < 2 or path[0] != source or path[-1] != self.hub
                or len(set(path)) != len(path) or not set(path) <= self.blocks.keys()
                or set(path[:-1]) & self.region):
            raise ValueError('unsupported_writer_path')
        registers = dict(self.incoming[source])
        last = None
        refs = []
        for node, next_node in zip(path, path[1:]):
            successors = self.blocks[node]['successors']
            if (len(successors) != 1 or successors[0]['kind'] not in ('branch', 'fallthrough')
                    or not successors[0]['in_function'] or successors[0]['target'] != next_node):
                raise ValueError('unsupported_writer_path:' + node)
            for row in self.groups[node]:
                refs.append(insn_ref(row))
                if effect(registers, row, self.register):
                    last = row
        if (last is None or last['module_offset'] != point['write_at'] or is_call(last['mnemonic'])):
            raise ValueError('register_writer_definition_mismatch')
        state = read(registers, self.register)
        if state.mask != FULL32:
            raise ValueError('unknown_final_register_state:' + last['module_offset'])
        return path, last['module_offset'], registers, state, refs

    def route_state(self, registers, state):
        node = self.hub
        seen = set()
        path, facts, refs = [], [], []
        while node in self.region:
            if node in seen:
                raise ValueError('dispatcher_cycle:' + node)
            seen.add(node)
            path.append(node)
            group = self.groups[node]
            refs.extend(map(insn_ref, group))
            pending = None
            for row in group[:-1]:
                op, args = row['mnemonic'], operands(row)
                if pure_compare(op, args):
                    pending = self.comparison(row, registers)
                elif op in MOVES and GPR.fullmatch(args[0]) and args[0][1:] != self.register[1:]:
                    effect(registers, row, self.register)
                elif op not in IGNORED:
                    raise ValueError('unsupported_dispatcher_instruction:' + row['module_offset'])
            tail = group[-1]
            op = tail['mnemonic']
            edges = self.blocks[node]['successors']
            if op.startswith('b.'):
                points = self.comparisons[node]
                fact = self.branch_fact(node, tail, pending, points, state)
                kind = 'branch' if fact['taken'] else 'fallthrough'
                facts.append(fact)
            else:
                if op != 'b' and (op not in IGNORED and op not in MOVES):
                    raise ValueError('unsupported_dispatcher_exit:' + tail['module_offset'])
                if op in MOVES and effect(registers, tail, self.register):
                    raise ValueError('dispatcher_clobbers_state:' + tail['module_offset'])
                if pending is not None or self.comparisons[node]:
                    raise ValueError('dispatcher_comparison_mismatch:' + node)
                kind = 'branch' if op == 'b' else 'fallthrough'
            matching = [edge for edge in edges if edge['kind'] == kind and edge['in_function']]
            if len(matching) != 1:
                raise ValueError('dispatcher_missing_successor:' + node)
            node = matching[0]['target']
            if op.startswith('b.'):
                fact['successor'] = node
                refs.extend(ref for definitions in fact['operand_refs'].values() for ref in definitions)
        if node not in self.entries or node not in self.blocks or not facts:
            raise ValueError('dispatcher_unmatched_target:' + node)
        return path + [node], facts, refs

    def comparison(self, row, registers):
        args = operands(row)
        compared = compare_operands(row['mnemonic'], args)
        values, refs = {}, {}
        for operand in compared[:2]:
            if operand in ZERO or immediate(operand) is not None:
                continue
            bits = read(registers, operand)
            size = width(operand)
            if bits.mask == (1 << size) - 1:
                values[operand] = present(bits.value, size)
                refs[operand] = sorted(bits.refs)
        return row, args, values, refs

    def branch_fact(self, node, tail, pending, points, state):
        if pending is None or len(points) != 1:
            raise ValueError('dispatcher_comparison_mismatch:' + node)
        row, args, values, refs = pending
        point = points[0]
        site = row['module_offset']
        op = row['mnemonic']
        if (point['compare_at'] != site or point['branch_at'] != tail['module_offset']
                or point['condition'] != tail['mnemonic'] or point['operands'] != args
                or self.register not in compare_operands(op, args)[:2]):
            raise ValueError('dispatcher_comparison_mismatch:' + node)
        if values.get(self.register) != present(state.value, 32):
            raise ValueError('dispatcher_clobbers_state:' + site)
        fact = {'block': node, 'site': site, 'branch_at': tail['module_offset'],
                'condition': tail['mnemonic'], 'mnemonic': op, 'operands': args,
                'values': values, 'operand_refs': refs}
        fact['taken'] = compare_result(fact, values)
        if fact['taken'] is None:
            raise ValueError('unknown_dispatcher_compare_operand:' + site)
        return fact

    def prove(self, source):
        path, site, registers, state, source_refs = self.writer_state(source)
        route, facts, route_refs = self.route_state(registers, state)
        alternative = {'guard_ast': {'op': 'const', **present(1, 1)},
                       'state_ast': {'op': 'const', **present(state.value, 32)},
                       'target_ast': None, 'target_block': route[-1], 'route_path': route,
                       'comparison_facts': facts, 'observation_ids': [],
                       'instruction_refs': list(dict.fromkeys(
                           source_refs + sorted(state.refs) + route_refs)), 'status': 'static_proven'}
        return path, site, alternative


def observed_value(sample, expected):
    return (isinstance(sample, dict) and sample.get('width') == expected['width']
            and isinstance(sample.get('hex'), str)
            and re.fullmatch(r'0x[0-9a-fA-F]+', sample['hex']) is not None
            and int(sample['hex'], 16) == int(expected['hex'], 16))


def corroborate(record, register, path, site, alternative, register_paths):
    """Check one paired D3 occurrence against an independently proven route."""
    quality = record.get('quality') or {}
    transfer = record.get('transfer') or {}
    route = record.get('route') or {}
    if not quality.get('complete') or quality.get('ambiguous'):
        return 'incomplete_observation'
    if ((transfer.get('kind'), transfer.get('phase'), transfer.get('location'), transfer.get('site'))
            != ('state_write', 'after', register, site)):
        return 'observation_transfer_mismatch'
    if not observed_value(transfer.get('value'), alternative['state_ast']):
        return 'observation_conflict'
    if (route.get('immediate_successor') != path[1]
            or route.get('eventual_target') != alternative['target_block']
            or route.get('target_status') != 'observed_candidate_boundary'):
        return 'observation_conflict'
    facts = alternative['comparison_facts']
    reads = route.get('dispatch_reads', [])
    if len(reads) != len(facts):
        return 'dispatcher_read_mismatch'
    for fact, actual in zip(facts, reads):
        if (actual.get('site') != fact['site'] or actual.get('block') != fact['block']
                or actual.get('location') != register or actual.get('phase') != 'before'):
            return 'dispatcher_read_mismatch'
        values = actual.get('values', {})
        expected = fact['values']
        if (values.keys() != expected.keys()
                or any(not observed_value(values[key], value) for key, value in expected.items())
                or not observed_value(actual.get('value'), expected[register])):
            return 'dispatcher_read_mismatch'
    observed_path = register_paths.get(record['id'])
    if observed_path is None:
        return 'unverified_observation_path'
    if observed_path != path[:-1] + alternative['route_path']:
        return 'observation_conflict'
    return None


def coverage(alternatives):
    return {'normal_exits_static': len(alternatives),
            'alternatives_observed': sum(
                alt['status'] == 'observed_and_static_proven' for alt in alternatives),
            'guards_disjoint': True if alternatives else None,
            'guards_exhaustive': True if alternatives else None}


def infer_register(instructions, cfg, structure, observations, binary_id, *, register_paths=None):
    inputs = {'instruction_table': instructions, 'static_cfg': cfg, 'structure_candidates': structure,
              'transition_observations': observations}
    metadata = {'function': observations.get('function'), 'structure_id': observations.get('structure_id'),
                'plan_id': observations.get('plan_id'), 'binary_id': binary_id, 'strategy': REGISTER_STRATEGY,
                'input_hashes': {kind: digest(data) for kind, data in inputs.items()}}
    failures, rules = [], []
    try:
        candidate = selected_candidate(structure)
    except ValueError:
        return ({**metadata, 'rules': []},
                {**metadata, 'unresolved': [{'reason': 'no_selected_candidate'}]})
    prover, error = None, None
    try:
        prover = RegisterProof(instructions, cfg, candidate)
    except (ValueError, KeyError, IndexError, TypeError) as fault:
        error = str(fault)
    records = defaultdict(list)
    register_paths = register_paths or {}
    for record in observations.get('records', []):
        records[(record.get('origin') or {}).get('source_block')].append(record)
    unsupported = {item['source_block']: item['reason']
                   for item in observations.get('plan_unsupported', [])}
    register = candidate['state_carrier']['register']
    sources = set(candidate['state_writers'])
    for source in ordered(sources):
        reasons, alternatives, refs = [], [], []
        path = site = None
        try:
            if error:
                raise ValueError(error)
            if source in unsupported:
                raise ValueError('probe_plan_unsupported:' + unsupported[source])
            path, site, alternative = prover.prove(source)
            refs = alternative['instruction_refs']
            alternatives.append(alternative)
            if not records[source]:
                reasons.append({'reason': 'missing_observation'})
            corroborated = contradicted = False
            for record in records[source]:
                reason = corroborate(record, register, path, site, alternative, register_paths)
                identity = record.get('id')
                if reason:
                    reasons.append({'reason': reason, 'observation_id': identity})
                if reason is None:
                    corroborated = True
                    alternative['observation_ids'].append(identity)
                elif reason in ('observation_conflict', 'dispatcher_read_mismatch'):
                    contradicted = True
                    alternative['observation_ids'].append(identity)
            if contradicted:
                alternative['status'] = 'contradicted'
            elif corroborated:
                alternative['status'] = 'observed_and_static_proven'
        except (ValueError, KeyError, IndexError, TypeError) as fault:
            if records[source]:
                reasons.extend({'reason': str(fault), 'observation_id': item.get('id')}
                               for item in records[source])
            else:
                reasons.append({'reason': str(fault)})
        failures.extend({'source_block': source, **reason} for reason in reasons)
        rules.append({'source_block': source, 'transfer_kind': 'state_write', 'state_location': register,
                      'writer_path': path, 'transfer_site': site, 'alternatives': alternatives,
                      'coverage': coverage(alternatives), 'evidence': refs, 'unresolved': reasons})
    for source in ordered(set(records) - sources - {None}):
        failures.extend({'source_block': source, 'reason': 'unexpected_register_observation_source',
                         'observation_id': record.get('id')} for record in records[source])
    if prover is not None:
        for source in ordered(prover.entries & prover.incoming.keys()):
            group = prover.groups[source]
            if not group or group[-1]['mnemonic'] != 'ret' or prover.blocks[source]['successors']:
                continue
            refs = list(map(insn_ref, group))
            alternative = {'guard_ast': {'op': 'const', **present(1, 1)}, 'state_ast': None, 'target_ast': None,
                           'target_block': None, 'observation_ids': [], 'instruction_refs': refs,
                           'status': 'static_proven'}
            rules.append({'source_block': source, 'transfer_kind': 'return', 'state_location': None,
                          'alternatives': [alternative], 'coverage': coverage([alternative]),
                          'evidence': refs, 'unresolved': []})
    return {**metadata, 'rules': rules}, {**metadata, 'unresolved': failures}
