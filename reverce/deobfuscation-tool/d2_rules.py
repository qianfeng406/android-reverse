"""Bounded fact extraction and typed D2 role bindings for ARM64 compare chains."""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable
import re


D2_COMPOSITION_VERSION = 'shared-return-comparison-chain@1'
STACK_RECIPE = 'stack_comparison_chain_v1'
REGISTER_RECIPE = 'register_comparison_chain_v1'
DEFAULT_DISCOVERY_STRATEGY = 'shared_return_comparison_chain_v1'

WREG = re.compile(r'\bw(?:[12]?\d|30)\b')
STACK_REG = re.compile(r'\b(?:sp|x29)\b')
GPR = re.compile(r'[wx](?:[12]?\d|30)\Z')
IMM = re.compile(r'#?(-?0x[\da-f]+|-?\d+)\Z')
LIMIT = 4096
PATH_DEPTH = 8


def ordered(values):
    return sorted(values, key=lambda value: int(value, 16))


def insn_ref(instruction):
    return 'insn:' + instruction['module_offset']


def is_store(mnemonic):
    return mnemonic.startswith(('str', 'stur', 'stp', 'stlr', 'stxr', 'stlxr', 'stadd', 'stclr', 'steor', 'stset', 'st1', 'st2', 'st3', 'st4'))


def is_call(mnemonic):
    return mnemonic in ('bl', 'blr', 'blraa', 'blrab', 'svc', 'hvc', 'smc')


def is_side_effect(instruction):
    return is_store(instruction['mnemonic']) or is_call(instruction['mnemonic'])


@dataclass(frozen=True)
class Carrier:
    kind: str
    width: int
    location: str

    def record(self):
        return {'kind': self.kind, 'width': self.width,
                ('register' if self.kind == 'register' else 'slot'): self.location}


@dataclass(frozen=True)
class BindingFacts:
    hub: str
    carrier: Carrier
    details: dict


def region_fact(facts, dependencies):
    return 'satisfied', None, facts.details['region_refs']


def location_fact(facts, dependencies):
    if not facts.carrier.width:
        return 'missing', 'unknown_access_width', facts.details['location_refs']
    return 'satisfied', None, facts.details['location_refs']


def returning_stack_writes(facts, dependencies):
    source_points = facts.details['writer_points']
    reason = facts.details['reasons'].get('C')
    return ('missing' if reason else 'satisfied', reason, ['insn:' + point['write_at'] for point in source_points])


def returning_gpr_definitions(facts, dependencies):
    points = facts.details['writer_points']
    refs = facts.details['writer_refs']
    if len({point['block'] for point in points if point['returning']}) < 2 or any(
            not point['complete'] for point in points):
        return 'missing', 'need_two_complete_returning_definitions', refs
    if any(any(is_call(part['mnemonic']) for part in point['definitions']) for point in points):
        return 'missing', 'call_clobbers_returning_definition', refs
    return 'satisfied', None, refs


def stack_consumers(facts, dependencies):
    reason = facts.details['reasons'].get('D')
    return ('missing' if reason else 'satisfied', reason, facts.details['point_refs'])


def gpr_consumers(facts, dependencies):
    refs = facts.details['point_refs']
    if facts.details['has_chain'] and all(p['incoming_value_live'] for p in facts.details['comparison_points']):
        if dependencies['gpr32_definitions'][0] != 'satisfied':
            return 'missing', 'missing_reaching_definition', refs
        return 'satisfied', None, refs
    return 'missing', 'incomplete_or_shadowed_compare_chain', refs


def trace_windows(facts, dependencies):
    refs = [ref for window in facts.details['observation_windows']
            for ref in window['evidence'] + window.get('observed_route_evidence', [])]
    return ('satisfied', None, refs) if refs else ('missing', 'missing_complete_return_window', [])


def competing_explanations(facts, dependencies):
    details = facts.details
    refs = details['check_refs']
    if details.get('simple_count'):
        return 'refuted', 'ordinary_loop_counter', refs
    if details.get('route_overwrite'):
        return 'refuted', 'route_overwrite', refs
    if details.get('business'):
        return 'missing', 'business_state_machine', refs
    reason = details.get('reasons', {}).get('F')
    return ('not_applicable' if reason else 'satisfied', reason, refs)


@dataclass(frozen=True)
class Rule:
    name: str
    role: str
    inputs: tuple
    output: str
    evaluate: Callable
    architecture: str = 'arm64'
    version: int = 1
    parameters: tuple = ()
    reference_types: tuple = ('block', 'insn', 'trace')
    counterexamples: tuple = ()


A = Rule('static_shared_return', 'A', (), 'return_region', region_fact, parameters=('path_depth',))
B_STACK = Rule('stack_location_width', 'B', ('return_region',), 'stack_location', location_fact)
B_REG = Rule('gpr32_location', 'B', ('return_region',), 'gpr32_location', location_fact)
C_STACK = Rule('returning_slot_write', 'C', ('stack_location',), 'stack_writes', returning_stack_writes)
C_REG = Rule('returning_gpr_definition', 'C', ('gpr32_location',), 'gpr32_definitions', returning_gpr_definitions,
             counterexamples=('partial_or_unknown_definition',))
D_STACK = Rule('slot_load_comparison', 'D', ('stack_location', 'stack_writes'), 'route_consumers', stack_consumers)
D_REG = Rule('live_gpr_comparison', 'D', ('gpr32_location', 'gpr32_definitions'), 'route_consumers', gpr_consumers,
             counterexamples=('route_overwrite', 'incomplete_or_shadowed_compare_chain'))
E = Rule('return_observation_window', 'E', ('return_region',), 'trace_windows', trace_windows,
         counterexamples=('missing_complete_return_window',))
F = Rule('check_competing_explanations', 'F', ('route_consumers', 'trace_windows'), 'checks', competing_explanations,
         counterexamples=('ordinary_loop_counter', 'business_state_machine'))
RECIPES = {
    STACK_RECIPE: (A, B_STACK, C_STACK, D_STACK, E, F),
    REGISTER_RECIPE: (A, B_REG, C_REG, D_REG, E, F),
}


def check_recipe(rules):
    known = set()
    if [rule.role for rule in rules] != list('ABCDEF'):
        raise ValueError('D2 recipe must implement each role A–F')
    for rule in rules:
        if not callable(rule.evaluate):
            raise ValueError('D2 rule evaluator must be callable: ' + rule.name)
        if not set(rule.inputs) <= known:
            raise ValueError('D2 recipe has unsatisfied fact dependencies at ' + rule.name)
        known.add(rule.output)


for recipe_rules in RECIPES.values():
    check_recipe(recipe_rules)


def evaluate_recipe(recipe, facts):
    check_recipe(RECIPES[recipe])
    results = {}
    for rule in RECIPES[recipe]:
        dependencies = {name: results[name] for name in rule.inputs}
        results[rule.output] = rule.evaluate(facts, dependencies)
    return [results[rule.output] for rule in RECIPES[recipe]]


def binding(recipe, hub, carrier, results, *, failure_status='unexplained_route', **details):
    roles = {}
    for rule, (status, reason, evidence) in zip(RECIPES[recipe], results):
        roles[rule.role] = {'rule': rule.name, 'type': rule.output, 'status': status,
                            'reason': reason, 'evidence': sorted(set(evidence))}
    statuses = {item['status'] for item in roles.values()}
    outcome = ('refuted' if 'refuted' in statuses else failure_status
               if statuses - {'satisfied'} else 'supported')
    return {'recipe': recipe, 'hub': hub, 'carrier': carrier.record(), 'status': outcome,
            'roles': roles, 'evidence': sorted({ref for role in roles.values() for ref in role['evidence']}),
            **details}


class Analysis:
    def __init__(self, instructions, cfg, trace, observations, binary_id):
        self.blocks = {block['start']: block for block in cfg['blocks']}
        self.predecessors = defaultdict(set)
        self.successors = {}
        for start, block in self.blocks.items():
            targets = {edge['target'] for edge in block['successors']
                       if edge['in_function'] and edge['kind'] in ('branch', 'fallthrough')}
            self.successors[start] = targets
            for target in targets:
                self.predecessors[target].add(start)
        ranges = sorted((int(b['start'], 16), int(b['end_exclusive'], 16), b['start'])
                        for b in self.blocks.values())
        range_starts = [lower for lower, _, _ in ranges]

        def mapped(offset):
            position = int(offset, 16)
            index = bisect_right(range_starts, position) - 1
            if index >= 0 and position < ranges[index][1]:
                return ranges[index][2]
            return None

        self.instructions = {address: [] for address in self.blocks}
        for instruction in sorted(instructions['instructions'], key=lambda insn: int(insn['module_offset'], 16)):
            block = mapped(instruction['module_offset'])
            if block is not None:
                self.instructions[block].append(instruction)
        self.visits, self.observed, self.event_refs, self.visit_refs, self.run_count = observations
        self.complete_refs = self.visit_refs
        self.complete_edges = self.event_refs
        if 'indexed_summary' not in trace:
            self.complete_refs = defaultdict(list)
            self.complete_edges = defaultdict(list)
            for run in trace['runs']:
                events = run['events']
                if run.get('status', 'complete') != 'complete' or any(
                    event['type'] in ('lost', 'truncated') or event['event_index'] != index
                    for index, event in enumerate(events, 1)
                ):
                    continue
                prior = None
                for event in events:
                    location = event.get('start') or {}
                    offset = location.get('module_offset')
                    address = mapped(offset) if (event['type'] == 'block' and offset is not None
                                                 and (not binary_id or location.get('binary_id') == binary_id)) else None
                    if address:
                        ref = 'trace:%s:%s:%s:%s' % (run['run_id'], run['thread_id'],
                                                     run['invocation_id'], event['event_index'])
                        if len(self.complete_refs[address]) < 20:
                            self.complete_refs[address].append(ref)
                        if prior is not None and len(self.complete_edges[prior, address]) < 20:
                            self.complete_edges[prior, address].append(ref)
                    prior = address
        self.exhausted = True

    def hubs(self):
        return sorted((hub for hub in self.blocks if len(self.predecessors[hub]) >= 2),
                      key=lambda hub: (-len(self.predecessors[hub]), -self.visits[hub], int(hub, 16)))

    def is_trampoline(self, block):
        return len(self.successors[block]) == 1 and all(
            insn['mnemonic'] in ('b', 'nop', 'bti') for insn in self.instructions[block])

    def return_paths(self, hub):
        """Walk back through unconditional one-edge hops and preserve their full paths."""
        pending = [(source, hub) for source in reversed(ordered(self.predecessors[hub])) if source != hub]
        paths = []
        examined = 0
        while pending:
            examined += 1
            if examined > LIMIT:
                self.exhausted = False
                break
            path = pending.pop()
            source = path[0]
            predecessors = self.predecessors[source] - set(path)
            if not self.is_trampoline(source) or not predecessors:
                paths.append(path)
            elif len(path) > PATH_DEPTH:
                self.exhausted = False
            else:
                pending.extend((ancestor, *path) for ancestor in reversed(ordered(predecessors)))
        return paths

    def region(self, hub, stopped):
        pending = [hub]
        reached = set()
        while pending:
            block = pending.pop()
            if block in reached or (block != hub and block in stopped) or block not in self.blocks:
                continue
            if len(reached) == LIMIT:
                self.exhausted = False
                break
            reached.add(block)
            pending.extend(reversed(ordered(self.successors[block])))
        return reached

    def windows(self, hub, paths):
        windows = []
        for path in paths:
            # An indexed edge ref points at the target event. The index only emits
            # adjacent, same-invocation edges without recorder gaps.
            edge_refs = [self.complete_edges.get(pair, []) for pair in zip(path, path[1:])]
            for target_ref in edge_refs[-1]:
                prefix, target_index = target_ref.rsplit(':', 1)
                end = int(target_index)
                first = end - len(path) + 1
                expected = [f'{prefix}:{index}' for index in range(first + 1, end + 1)]
                if any(ref not in refs for ref, refs in zip(expected, edge_refs)):
                    continue
                earlier = next((ref for ref in self.complete_refs.get(hub, [])
                                if ref.rsplit(':', 1)[0] == prefix and int(ref.rsplit(':', 1)[1]) < first), None)
                if earlier is None:
                    continue
                windows.append({'source': path[0], 'hub': hub, 'path': list(path),
                                'evidence': [earlier, f'{prefix}:{first}', *expected]})
                break
        return windows


    def extend_windows(self, windows, routing):
        """Attach the contiguous observed route suffix when indexed edges cover it."""
        result = []
        for window in windows:
            node = window['hub']
            prefix, index = window['evidence'][-1].rsplit(':', 1)
            route = [node]
            refs = []
            for offset in range(1, PATH_DEPTH + 1):
                ref = f'{prefix}:{int(index) + offset}'
                target = next((candidate for candidate in ordered(self.successors[node])
                               if ref in self.complete_edges.get((node, candidate), [])), None)
                if target is None:
                    break
                refs.append(ref)
                route.append(target)
                if target not in routing:
                    break
                node = target
            result.append({**window, 'observed_route': route,
                           'observed_route_evidence': refs,
                           'observed_execution_entry': route[-1] if refs and route[-1] not in routing else None})
        return result


def operands(insn):
    return [part.strip().lower() for part in insn['operands'].split(',')]


def immediate(operand):
    match = IMM.fullmatch(operand)
    return int(match[1], 0) if match else None


def definitions(insn, register, *, width=32):
    """Return written bit mask/value and whether the old value is used."""
    op = insn['mnemonic']
    args = operands(insn)
    wide = 'x' + register[1:]
    full_mask = (1 << width) - 1
    if is_call(op):
        if op in ('svc', 'hvc', 'smc') or int(register[1:]) <= 18 or register == 'w30':
            return (full_mask, None, False)
        return None
    no_destination = ('cmp', 'cmn', 'tst', 'ccmp', 'ccmn', 'b', 'br', 'braa', 'brab', 'ret',
                      'retaa', 'retab', 'cbz', 'cbnz', 'tbz', 'tbnz', 'nop', 'bti', 'prfm', 'msr')
    if is_store(op):
        # Exclusive stores write a status register. Base writeback is also a definition.
        if op.startswith(('stxr', 'stlxr', 'stxp', 'stlxp')) and args[0] == register:
            return (full_mask, None, False)
        args = []
    elif op in no_destination or op.startswith('b.'):
        return None
    if re.search(r'\[\s*' + wide + r'\s*(?:,[^\]]*)?\]\s*(?:!|,)', insn['operands'], re.I):
        return (full_mask, None, False)
    if not args:
        return None
    multiple = op.startswith(('ldp', 'ldnp', 'ldxp', 'ldaxp', 'casp'))
    if not any(arg in (register, wide) for arg in args[:2 if multiple else 1]):
        return None
    if op not in ('mov', 'movz', 'movn', 'movk'):
        return (full_mask, None, register in args[1:] or wide in args[1:])
    literal = immediate(args[1]) if len(args) > 1 else None
    shift = immediate(re.sub(r'^lsl\s+', '', args[2])) if len(args) > 2 else 0
    if literal is None or shift is None or shift < 0 or shift > 48 or shift % 16:
        return (full_mask, None, False)
    value = literal << shift
    if op == 'movk':
        mask = (0xffff << shift) & full_mask
        if width == 64 and args[0] == register:
            mask |= 0xffffffff00000000
            value &= 0xffffffff
        return (mask, value & mask, False) if mask else None
    return (full_mask, (~value if op == 'movn' else value) & full_mask, False)


def comparison_points(group, *, register_pattern=WREG, arithmetic=False):
    """Link explicit AArch64 flag setters and B.cond within a basic block."""
    pending = None
    for insn in group:
        op = insn['mnemonic']
        if op in ('cmp', 'cmn', 'tst', 'subs', 'adds', 'ands'):
            args = operands(insn)
            if op in ('subs', 'adds', 'ands') and args[0] not in ('wzr', 'xzr') and not arithmetic:
                pending = None
                continue
            if op in ('subs', 'adds', 'ands'):
                args = args[1:]
            pending = (insn, tuple({arg for arg in args if register_pattern.fullmatch(arg)}))
        elif (op in ('ccmp', 'ccmn', 'fcmp', 'fcmpe', 'fccmp', 'fccmpe', 'rmif', 'setf8', 'setf16',
                     'adcs', 'sbcs', 'negs', 'ngcs', 'cfinv', 'axflag', 'xaflag', 'msr')
              or is_call(op)):
            pending = None
        elif op.startswith('b.') and op not in ('b.al', 'b.nv') and pending is not None:
            compare, registers = pending
            for register in sorted(registers):
                yield register, compare, insn
            pending = None


def writer_fact(analysis, path, register):
    live = []
    seen = []
    for block in path[:-1]:
        for insn in analysis.instructions[block]:
            effect = definitions(insn, register)
            if effect is None:
                continue
            mask, value, dependent = effect
            entry = {'block': block, 'write_at': insn['module_offset'], 'mask': mask,
                     'value': value, 'depends_on_prior_value': dependent, 'mnemonic': insn['mnemonic']}
            seen.append(entry)
            live = [{**old, 'mask': old['mask'] & ~mask} for old in live if old['mask'] & ~mask]
            live.append(entry)
    if not live:
        return None
    mask = sum(part['mask'] for part in live)
    constant = all(part['value'] is not None for part in live) and mask == 0xffffffff
    return {'block': path[0], 'path': list(path), 'write_at': live[-1]['write_at'], 'definitions': live,
            'overwritten_definitions': [part for part in seen if part['write_at'] not in {
                contribution['write_at'] for contribution in live}],
            'complete': mask == 0xffffffff, 'defined_mask': mask,
            'constant': sum(part['value'] & part['mask'] for part in live) if constant else None}


def live_before(analysis, hub, region, register):
    """Must analysis of the incoming carrier bits at each reachable instruction."""
    by_block = {hub: True}
    points = {}
    pending = [hub]
    while pending:
        block = pending.pop()
        live = by_block[block]
        for insn in analysis.instructions[block]:
            points[insn['module_offset']] = live
            if definitions(insn, register) is not None:
                live = False
        for successor in ordered(analysis.successors[block] & region):
            if successor == hub:
                continue
            if successor not in by_block or (by_block[successor] and not live):
                by_block[successor] = live
                pending.append(successor)
    return points
def route_facts(analysis, hub, region, register, comparisons):
    live = live_before(analysis, hub, region, register)
    result = []
    for block in ordered(region & comparisons.keys()):
        for name, compare, branch in comparisons[block]:
            if name == register:
                result.append({'block': block, 'compare_at': compare['module_offset'],
                               'branch_at': branch['module_offset'], 'condition': branch['mnemonic'],
                               'operands': operands(compare), 'incoming_value_live': live[compare['module_offset']]})
    return result


def business_reads(analysis, hub, region, register):
    """Track explicit data uses, including carrier-derived values reaching a return."""
    names = re.compile(r'\b[wx]([12]?\d|30)\b')
    by_block = {hub: {register}}
    reads = set()
    pending = [hub]
    while pending:
        block = pending.pop()
        live = by_block[block].copy()
        for insn in analysis.instructions[block]:
            op = insn['mnemonic']
            args = operands(insn)
            address = insn['module_offset']
            mentioned = {'w' + n for n in names.findall(insn['operands'].lower())}
            if (is_store(op) or op in ('cbz', 'cbnz', 'tbz', 'tbnz')) and mentioned & live:
                reads.add(address)
            if op.startswith('ret') and 'w0' in live:
                reads.add(address)
            if is_call(op):
                if any('w' + str(number) in live for number in range(8)):
                    reads.add(address)
                live = {name for name in live if definitions(insn, name) is None}
                continue
            sources = {'w' + n for n in names.findall(','.join(args[1:]))}
            tainted_source = bool(sources & live)
            for destination in mentioned:
                effect = definitions(insn, destination)
                if effect is None:
                    continue
                mask, _, _ = effect
                if (tainted_source and not is_store(op)) or (mask != 0xffffffff and destination in live):
                    live.add(destination)
                else:
                    live.discard(destination)
        for target in ordered(analysis.successors[block] & region):
            if target == hub:
                continue
            if target not in by_block or not live <= by_block[target]:
                by_block.setdefault(target, set()).update(live)
                pending.append(target)
    return ordered(reads)


def indexed_comparisons(analysis):
    return {block: tuple(comparison_points(group)) for block, group in analysis.instructions.items()
            if len(analysis.successors[block]) >= 2}


def comparison_region(analysis, hub, region, points):
    """Find nodes linking the entrance and compare sites before handing off to case bodies."""
    frontier = [point['block'] for point in points]
    routing = set()
    while frontier:
        node = frontier.pop()
        if node in routing:
            continue
        routing.add(node)
        if node != hub:
            frontier.extend(analysis.predecessors[node] & region)
    return routing


def begins_with_comparison(analysis, hub, points):
    compare_blocks = {point['block'] for point in points}
    seen = set()
    node = hub
    while node not in seen:
        if node in compare_blocks:
            return True
        if len(analysis.successors[node]) != 1:
            return False
        seen.add(node)
        node = next(iter(analysis.successors[node]))
        if node not in analysis.blocks:
            return False
    return False


def diagnostic_bindings(analysis):
    """Collect the minimum routable question without invoking reaching definitions."""
    comparisons = indexed_comparisons(analysis)
    rows = []
    examined = 0
    for hub in analysis.hubs():
        paths = analysis.return_paths(hub)
        source_windows = analysis.windows(hub, paths)
        if not source_windows:
            continue
        region = analysis.region(hub, {path[0] for path in paths})
        points_by_register = defaultdict(list)
        for block in ordered(region & comparisons.keys()):
            for register, compare, branch in comparisons[block]:
                points_by_register[register].append({'block': block, 'compare_at': compare['module_offset'],
                                                    'branch_at': branch['module_offset']})
        for register, points in sorted(points_by_register.items()):
            if examined == LIMIT:
                analysis.exhausted = False
                return rows
            examined += 1
            if len({point['block'] for point in points}) < 2:
                continue
            writers = []
            changes = []
            aliases = (register, 'x' + register[1:])
            for path in paths:
                for insn in analysis.instructions[path[0]]:
                    # Record possible destinations without tracing written bits or merging definitions.
                    args = operands(insn)
                    op = insn['mnemonic']
                    if args[0] not in aliases or is_store(op) or op in ('cmp', 'cmn', 'tst', 'ccmp', 'ccmn',
                                                                         'cbz', 'cbnz', 'tbz', 'tbnz', 'msr'):
                        continue
                    writers.append({'block': path[0], 'write_at': insn['module_offset'], 'path': list(path)})
                    changes.append((op, len(args) > 2 and args[1] in aliases and immediate(args[2]) is not None))
            windows = [window for window in source_windows if window['source'] in {w['block'] for w in writers}]
            if not windows:
                continue
            writer_refs = ['insn:' + writer['write_at'] for writer in writers]
            point_refs = ['insn:' + point[key] for point in points for key in ('compare_at', 'branch_at')]
            window_refs = [ref for window in windows for ref in window['evidence']]
            side_effects = [insn['module_offset'] for block in ordered(region | {writer['block'] for writer in writers})
                            for insn in analysis.instructions[block] if is_side_effect(insn)]
            recurrence_update = {'add', 'adds', 'sub', 'subs'}
            counter = any(op in recurrence_update and self_update for op, self_update in changes) and all(
                op in ('mov', 'movz', 'movk', 'movn') or (op in recurrence_update and self_update)
                for op, self_update in changes)
            checks = ('refuted', 'ordinary_loop_counter', writer_refs) if counter else (
                'not_applicable', 'register_recipe_not_selected', ['insn:' + address for address in side_effects])
            results = [
                ('satisfied', None, ['block:' + hub]),
                ('satisfied', None, writer_refs + point_refs),
                ('missing', 'returning_definition_not_traced', writer_refs),
                ('missing', 'compare_input_not_traced', point_refs),
                ('satisfied', None, window_refs),
                checks,
            ]
            rows.append(binding(REGISTER_RECIPE, hub, Carrier('register', 32, register), results,
                                writer_points=writers, comparison_points=points, observation_windows=windows,
                                side_effects=side_effects, counterexamples=['ordinary_loop_counter'] if counter else []))
    return rows


def register_bindings(analysis):
    comparisons = indexed_comparisons(analysis)
    output = []
    diagnostic = []
    evaluated = 0
    for hub in analysis.hubs():
        paths = analysis.return_paths(hub)
        if not paths:
            continue
        broad_region = analysis.region(hub, {path[0] for path in paths})
        registers = sorted({register for block in broad_region & comparisons.keys()
                            for register, _, _ in comparisons[block]})
        for register in registers:
            if evaluated == LIMIT:
                analysis.exhausted = False
                return output, diagnostic
            evaluated += 1
            writers = [fact for path in paths if (fact := writer_fact(analysis, path, register))]
            sources = {fact['block'] for fact in writers}
            stopped = sources | {path[1] for path in paths if path[0] in sources and len(path) > 2}
            region = analysis.region(hub, stopped)
            reachable_sources = {target for node in region for target in analysis.successors[node]} & sources
            for fact in writers:
                fact['returning'] = fact['block'] in reachable_sources
            points = route_facts(analysis, hub, region, register, comparisons)
            windows = analysis.windows(hub, [tuple(fact['path']) for fact in writers])
            side_effects = [insn['module_offset'] for block in ordered(region | sources)
                            for insn in analysis.instructions[block] if is_side_effect(insn)]
            region_evidence = ['block:' + block for block in ordered({hub} | set(analysis.predecessors[hub]))]
            writer_refs = ['insn:' + part['write_at'] for fact in writers
                           for part in fact['definitions'] + fact['overwritten_definitions']]
            point_refs = ['insn:' + point[key] for point in points for key in ('compare_at', 'branch_at')]
            check_refs = ['insn:' + address for address in side_effects]
            state_constants = {fact['constant'] for fact in writers if fact['constant'] is not None}
            updates = [part for fact in writers for part in fact['definitions'] if part['depends_on_prior_value']]
            simple_count = bool(updates) and all(
                part['mnemonic'] in ('add', 'adds', 'sub', 'subs') for part in updates
            ) and all(fact['constant'] is not None or any(part in updates for part in fact['definitions'])
                      for fact in writers)
            business = business_reads(analysis, hub, region, register)
            routing = comparison_region(analysis, hub, region, points)
            windows = analysis.extend_windows(windows, routing)
            routing_effects = [insn['module_offset'] for block in ordered(routing)
                               for insn in analysis.instructions[block] if is_side_effect(insn)]
            has_chain = len({point['block'] for point in points}) >= 2 and begins_with_comparison(analysis, hub, points)
            all_sources_complete = bool(writers) and all(fact['complete'] for fact in writers)
            uncertain_values = len(sources) >= 2 and all_sources_complete and (
                len(state_constants) < 2 or any(fact['constant'] is None for fact in writers))
            details = {
                'region_refs': region_evidence, 'location_refs': writer_refs + point_refs,
                'writer_refs': writer_refs, 'writer_points': writers, 'point_refs': point_refs,
                'comparison_points': points, 'has_chain': has_chain, 'observation_windows': windows,
                'check_refs': writer_refs + point_refs + check_refs + ['insn:' + address for address in business],
                'simple_count': simple_count, 'route_overwrite': any(not p['incoming_value_live'] for p in points),
                'business': bool(business or (has_chain and (routing_effects or uncertain_values))),
            }
            carrier = Carrier('register', 32, register)
            results = evaluate_recipe(REGISTER_RECIPE, BindingFacts(hub, carrier, details))
            reason = results[-1][1]
            failure_status = 'ambiguous_routes' if reason == 'business_state_machine' else 'unexplained_route'
            record = binding(REGISTER_RECIPE, hub, carrier, results, failure_status=failure_status,
                             writer_points=writers, comparison_points=points, observation_windows=windows,
                             dispatcher_blocks=ordered(routing), side_effects=side_effects,
                             business_use_points=business, routing_side_effects=routing_effects,
                             execution_entries=ordered({edge for node in routing for edge in analysis.successors[node]
                                                        if edge not in routing}),
                             counterexamples=[reason] if reason else [])
            output.append(record)
            if windows and len({point['block'] for point in points}) >= 2 and writers:
                diagnostic.append(record)
    return output, diagnostic


def stack_binding(analysis, hub, slot, width, writers, reads, comparisons, side_effects, *, reasons):
    observations = analysis.windows(hub, [(source, hub) for source in ordered(writers)])
    region_refs = ['block:' + address for address in ordered({hub} | analysis.predecessors[hub])]
    source_refs = ['insn:' + point['write_at'] for point in writers.values()]
    compare_refs = ['insn:' + point[key] for point in comparisons for key in ('compare_at', 'branch_at') if point.get(key)]
    carrier = Carrier('stack_slot', width, slot)
    facts = BindingFacts(hub, carrier, {
        'region_refs': region_refs, 'location_refs': source_refs + reads,
        'writer_points': list(writers.values()), 'point_refs': compare_refs + reads,
        'observation_windows': observations, 'check_refs': ['insn:' + x for x in side_effects],
        'reasons': reasons,
    })
    results = evaluate_recipe(STACK_RECIPE, facts)
    return binding(STACK_RECIPE, hub, carrier, results,
                   writer_points=[writers[address] for address in ordered(writers)], comparison_points=comparisons,
                   observation_windows=observations, side_effects=list(side_effects))
