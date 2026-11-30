"""D2 evidence rules for candidate flattened-control-flow regions."""
from collections import Counter, defaultdict
import re

from d2_rules import (Analysis, D2_COMPOSITION_VERSION, DEFAULT_DISCOVERY_STRATEGY, GPR, LIMIT, PATH_DEPTH,
                      REGISTER_RECIPE, STACK_RECIPE, comparison_points, definitions, diagnostic_bindings,
                      ordered, register_bindings, stack_binding)


DEFAULT_RULES = ('fanin', 'recurrence', 'routing', 'state_read', 'state_write', 'provenance', 'side_effect')
CORE_RULES = frozenset(('fanin', 'recurrence', 'routing', 'state_read', 'state_write'))
MEM = re.compile(r'\[\s*(sp|x29)(?:\s*,\s*#(0x[0-9a-f]+|\d+))?\s*\]', re.I)


def slots(instruction):
    return tuple('%s+%x' % (base.lower(), int(offset or '0', 0))
                 for base, offset in MEM.findall(instruction['operands']))


def choose_model_rules(proposal, current):
    requested = [x[5:] for x in proposal.get('checks_requested', []) if x.startswith('rule:')]
    unknown = set(requested) - set(DEFAULT_RULES)
    if unknown:
        raise ValueError('model selected unknown D2 rules: ' + ', '.join(sorted(unknown)))
    if not requested:
        return tuple(current), []
    return tuple(x for x in DEFAULT_RULES if x in CORE_RULES or x in requested), requested


def to_dot(structure):
    """Render observed order only; dashed arrows are not asserted CFG edges."""
    selected = next((x for x in structure['candidates'] if x['hub'] == structure['selected_candidate']), None)
    region = set(selected['dispatcher_blocks']) if selected else set()
    lines = ['digraph observed {', '  rankdir=LR;', '  node [shape=box];']
    for node in structure['observed_graph']['nodes']:
        start = node['start']
        color = 'lightblue' if start in region else 'white'
        lines.append('  "%s" [style=filled, fillcolor=%s, label="%s\\nvisits=%d"];' %
                     (start, color, start, node['visits']))
    for edge in structure['observed_graph']['observed_transitions']:
        lines.append('  "%s" -> "%s" [style=dashed, label="%d"];' %
                     (edge['source'], edge['target'], edge['count']))
    lines.append('}')
    return '\n'.join(lines) + '\n'


def observation_counts(cfg, trace, binary_id):
    if 'indexed_summary' in trace:
        summary = trace['indexed_summary']
        counts = Counter()
        refs = defaultdict(list)
        for edge in summary['observed']:
            pair = (edge['source'], edge['target'])
            counts[pair] = edge['count']
            refs[pair] = edge['event_evidence']
        return (Counter(summary['visits']), counts, refs,
                defaultdict(list, summary['visit_refs']), summary['run_count'])
    visits = Counter()
    observed = Counter()
    event_refs = defaultdict(list)
    visit_refs = defaultdict(list)
    ranges = [(int(b['start'],16), int(b['end_exclusive'],16), b['start']) for b in cfg['blocks']]
    for run in trace['runs']:
        last = None
        for event in run['events']:
            if event['type'] != 'block':
                last = None
                continue
            location = event.get('start') or {}
            if binary_id and location.get('binary_id') != binary_id:
                last = None
                continue
            offset = location.get('module_offset')
            if offset is None:
                last = None
                continue
            position = int(offset,16)
            address = next((name for lower,upper,name in ranges if lower <= position < upper), None)
            if address is None:
                last = None
                continue
            ref = 'trace:%s:%s:%s:%s' % (run['run_id'],run['thread_id'],run['invocation_id'],event['event_index'])
            visits[address] += 1
            if len(visit_refs[address]) < 20:
                visit_refs[address].append(ref)
            if last is not None:
                observed[(last, address)] += 1
                if len(event_refs[(last,address)]) < 20:
                    event_refs[(last,address)].append(ref)
            last = address
    return visits, observed, event_refs, visit_refs, len(trace['runs'])


def _stack_comparison_chain(analysis, enabled):
    blocks = analysis.blocks
    ins = analysis.instructions
    predecessors = analysis.predecessors
    writes = defaultdict(set)
    reads = defaultdict(set)
    for start, group in ins.items():
        for x in group:
            op = x['mnemonic']
            for slot in slots(x):
                if op.startswith('str') or op.startswith('stur') or op.startswith('stp'):
                    writes[slot].add(start)
                elif op.startswith('ldr') or op.startswith('ldur'):
                    reads[slot].add(start)
    visits, observed, event_refs, visit_refs, run_count = (analysis.visits, analysis.observed,
        analysis.event_refs, analysis.visit_refs, analysis.run_count)
    # A common return point is a candidate, not a verdict: real loops can have high fan-in.
    hubs = sorted((x for x in blocks if 'fanin' in enabled and len(predecessors[x]) >= 2),
                  key=lambda x: (-len(predecessors[x]), -visits[x], int(x, 16)))
    candidates = []
    bindings = []

    def access_width(instruction):
        mnemonic = instruction['mnemonic']
        if mnemonic.endswith(('b', 'sb')):
            return 8
        if mnemonic.endswith(('h', 'sh')):
            return 16
        if mnemonic.endswith('sw'):
            return 32
        register = instruction['operands'].split(',')[0].strip().lower()
        return {'w': 32, 'x': 64, 's': 32, 'd': 64, 'q': 128}.get(register[:1])

    def record_stack(hub, slot, writers, region=(), aliases=(), side_effects=(), **reasons):
        writer_points = {}
        for node in ordered(writers):
            matching = [x for x in ins[node] if x['mnemonic'].startswith(('str','stur','stp')) and slot in slots(x)]
            writer_points[node] = {'block': node, 'write_at': matching[-1]['module_offset'], 'path': [node, hub]}
        read_refs = []
        comparisons = []
        widths = set()
        def compare_loads(node, candidate_slots, audited_slots=()):
            group = ins[node]
            by_compare = defaultdict(list)
            for register, compare, branch in comparison_points(group, register_pattern=GPR, arithmetic=True):
                by_compare[compare['module_offset']].append((register, branch['module_offset']))
            loaded = {}
            for x in group:
                address = x['module_offset']
                for register, branch_at in by_compare[address]:
                    if register in loaded:
                        yield 'comparison', {'block': node, 'read_at': [loaded[register][0]],
                                             'compare_at': address, 'branch_at': branch_at}
                for register in list(loaded):
                    width = 64 if register.startswith('x') else 32
                    if definitions(x, 'w' + register[1:], width=width) is not None:
                        del loaded[register]
                dest = x['operands'].split(',')[0].strip().lower()
                op = x['mnemonic']
                if op.startswith(('str', 'stur', 'stp')):
                    for stored in set(slots(x)) & set(audited_slots):
                        original = loaded.get(dest)
                        transferred = op.startswith(('str', 'stur')) and original and original[1] == access_width(x)
                        yield 'store', (stored, transferred)
                if op.startswith(('ldr', 'ldur')) and GPR.fullmatch(dest):
                    accessed = set(slots(x))
                    if accessed & candidate_slots:
                        loaded[dest] = (address, access_width(x))
                        yield 'load', (address, access_width(x) if slot in accessed else None)

        typed_aliases = set(aliases)
        for node in ordered(region):
            stored = {name for name in typed_aliases if node in writes[name]}
            if not stored:
                continue
            for kind, point in compare_loads(node, {slot}, stored):
                if kind == 'store' and not point[1]:
                    typed_aliases.discard(point[0])
        for node in ordered(region):
            if len(analysis.successors[node]) < 2:
                continue
            for kind, point in compare_loads(node, {slot, *typed_aliases}):
                if kind == 'comparison':
                    comparisons.append(point)
                else:
                    address, width = point
                    read_refs.append('insn:' + address)
                    if width:
                        widths.add(width)
        if writers and not widths:
            widths.update(access_width(x) for node in writers for x in ins[node]
                          if x['mnemonic'].startswith(('str', 'stur', 'stp')) and slot in slots(x))
        if not comparisons:
            reasons.setdefault('D', 'missing_live_slot_comparison_and_branch')
        width = next(iter(widths)) if len(widths) == 1 else None
        row = stack_binding(analysis, hub, slot, width, writer_points, read_refs, comparisons,
                            side_effects, reasons=reasons)
        bindings.append(row)
        return row

    for hub in hubs:
        direct = predecessors[hub]
        # A state must be written by multiple blocks returning to this hub, then
        # read in the reachable routing region. Frequency alone is never enough.
        possible = sorted(writes, key=lambda s: (-len(writes[s] & direct), s))
        for slot in possible:
            writers = writes[slot] & direct
            if not writers:
                continue
            if ('state_write' not in enabled or 'recurrence' not in enabled or len(writers) < 2
                    or visits[hub] <= run_count):
                record_stack(hub, slot, writers, C='need_two_returning_slot_writers'
                             if len(writers) < 2 else 'legacy_recurrence_or_writer_gate')
                continue
            stop = writers | {node for node, group in ins.items()
                              if group and group[-1]['mnemonic'] == 'ret'}
            region = analysis.region(hub, stop)
            state_reads = reads[slot] & region
            routing = [x for x in region if sum(e['in_function'] is True for e in blocks[x]['successors']) >= 2]
            if 'state_read' not in enabled or 'routing' not in enabled or not state_reads or not routing:
                record_stack(hub, slot, writers, region, D='missing_slot_read_or_routing')
                continue
            # Dispatcher may copy the state into a second slot before comparing.
            aliases = set()
            for node in region:
                group = ins[node]
                if node not in state_reads:
                    continue
                loaded = {x['operands'].split(',')[0].strip() for x in group
                          if x['mnemonic'].startswith(('ldr','ldur')) and slot in slots(x)}
                for other in writes:
                    if other != slot and node in writes[other] and reads[other] & region and any(
                            x['mnemonic'].startswith(('str','stur')) and other in slots(x)
                            and x['operands'].split(',')[0].strip() in loaded for x in group):
                        aliases.add(other)
            consumers = {e['target'] for node in region for e in blocks[node]['successors']
                         if e['in_function'] and e['target'] not in region}
            side_effects = [x['module_offset'] for node in sorted(region, key=lambda a: int(a, 16))
                            for x in ins[node] if x['mnemonic'] in ('bl', 'blr', 'svc') or
                            (x['mnemonic'].startswith(('str','stur','stp')) and
                             not any(s in slots(x) for s in ({slot} | aliases)))]
            binding = record_stack(hub, slot, writers, region, aliases, side_effects)
            if binding['status'] != 'supported':
                continue
            comparison_reads = {point['block'] for point in binding['comparison_points']}
            evidence = ['block:' + hub] + visit_refs[hub][:3] + ['block:' + x for x in sorted(writers, key=lambda a: int(a, 16))]
            evidence += ['insn:' + x['module_offset'] for node in sorted(state_reads, key=lambda a: int(a, 16))
                         for x in ins[node] if x['mnemonic'].startswith(('ldr', 'ldur')) and slot in slots(x)]
            candidates.append({'hub': hub, 'state_slot': slot, 'state_aliases': sorted(aliases),
                               'dispatcher_blocks': sorted(region, key=lambda a: int(a, 16)),
                               'execution_entries': sorted(consumers, key=lambda a: int(a, 16)),
                               'state_writers': sorted(writers, key=lambda a: int(a, 16)),
                               'comparison_blocks': sorted(comparison_reads, key=lambda a: int(a, 16)),
                               'fan_in': len(direct), 'observed_visits': visits[hub],
                               'status': 'hypothesis', 'evidence': sorted(set(evidence)),
                               'rule_hits': ['fanin','routing','state_read','state_write']
                                            + (['recurrence'] if 'recurrence' in enabled and visits[hub] > run_count else [])
                                            + (['provenance'] if 'provenance' in enabled and comparison_reads else []),
                               'counterexamples': ['routing_side_effect:' + x for x in side_effects] if 'side_effect' in enabled else []})
    candidates.sort(key=lambda c: (-len(c['state_writers']), -len(c['comparison_blocks']),
                                   -c['fan_in'], int(c['hub'], 16)))
    selected = candidates[0] if candidates else None
    probes = []
    if selected:
        slot = selected['state_slot']
        for start in selected['state_writers']:
            group = ins[start]
            if not any(x['mnemonic'] in ('csel', 'csinc', 'csinv', 'csneg') for x in group):
                continue
            condition = [x for x in group if x['mnemonic'] in ('cmp', 'subs', 'tst')]
            store = [x for x in group if x['mnemonic'].startswith(('str', 'stur')) and slot in slots(x)]
            if condition and store:
                probes.append({'source_block': start, 'condition_at': condition[-1]['module_offset'],
                               'state_write_at': store[-1]['module_offset'], 'state_slot': slot,
                               'record': ['condition_operands', 'selected_state', 'immediate_successor', 'eventual_routed_target'],
                               'evidence': ['insn:' + condition[-1]['module_offset'],
                                            'insn:' + store[-1]['module_offset']]})
    graph = {'nodes': [{'start': x, 'visits': visits[x], 'static_in_degree': len(predecessors[x]),
                       'visit_evidence': visit_refs[x][:20]}
                       for x in sorted(blocks, key=lambda a: int(a, 16))],
             'observed_transitions': [{'source': a, 'target': b, 'count': n, 'direct_cfg_edge': None,
                                       'event_evidence': event_refs[(a,b)][:20]}
                                      for (a, b), n in sorted(observed.items())],
             'note': 'Adjacent observed target-module events are not asserted to be direct CFG edges.'}
    structure = {'rules_enabled': list(enabled), 'observed_graph': graph, 'candidates': candidates,
                 'selected_candidate': selected['hub'] if selected else None,
                 'unresolved': ['Alias/register links and complete side effects require D3–D5 verification.'] if selected else ['No region has corroborating observed recurrence, fan-in, routing, state read and returning state writers.']}
    plan = {'candidate_hub': selected['hub'] if selected else None, 'probes': probes,
            'unresolved': ['Pair eventual routed targets in D3; immediate successor alone is insufficient.'] if selected else ['No structure candidate; collect more runs or add a mechanism strategy.']}
    return structure, plan, bindings


DISCOVERY_STRATEGIES = {
    STACK_RECIPE: (STACK_RECIPE,),
    DEFAULT_DISCOVERY_STRATEGY: (STACK_RECIPE, REGISTER_RECIPE),
    REGISTER_RECIPE: (REGISTER_RECIPE,),
}


def discover_stack_comparison_chain(instructions, cfg, trace, enabled=DEFAULT_RULES, binary_id=None):
    return discover(instructions, cfg, trace, enabled, binary_id, STACK_RECIPE)


def discover(instructions, cfg, trace, enabled=DEFAULT_RULES, binary_id=None, strategy=None):
    selected_strategy = DEFAULT_DISCOVERY_STRATEGY if strategy is None else strategy
    if selected_strategy not in DISCOVERY_STRATEGIES:
        raise ValueError('unsupported D2 discovery strategy: ' + selected_strategy)
    enabled = tuple(enabled)
    unknown = set(enabled) - set(DEFAULT_RULES)
    if unknown:
        raise ValueError('unknown D2 rules: ' + ', '.join(sorted(unknown)))
    recipes = DISCOVERY_STRATEGIES[selected_strategy]
    analysis = Analysis(instructions, cfg, trace, observation_counts(cfg, trace, binary_id), binary_id)
    stack_selected = STACK_RECIPE in recipes
    structure, plan, stack = _stack_comparison_chain(analysis, enabled if stack_selected else ())
    register_enabled = REGISTER_RECIPE in recipes and CORE_RULES <= set(enabled)
    if register_enabled:
        register, diagnostic = register_bindings(analysis)
    else:
        register, diagnostic = [], diagnostic_bindings(analysis)
    confirmed = [item for item in register if item['status'] == 'supported']

    def anchor_order(row):
        return (analysis.is_trampoline(row['hub']), len(row['dispatcher_blocks']), int(row['hub'], 16))

    canonical = []
    for item in sorted(confirmed, key=anchor_order):
        current = next((anchor for anchor in canonical
                        if analysis.is_trampoline(item['hub']) and anchor['hub'] in item['dispatcher_blocks']
                        and item['carrier'] == anchor['carrier']
                        and item['comparison_points'] == anchor['comparison_points']
                        and {point['write_at'] for point in item['writer_points']} <=
                            {point['write_at'] for point in anchor['writer_points']}), None)
        if current is None:
            canonical.append(item)
        else:
            item['status'] = 'equivalent_return_region'
            item['canonical_hub'] = current['hub']
    confirmed = canonical
    stack_candidates = structure['candidates']
    stack_ties = []
    if stack_candidates:
        head = stack_candidates[0]
        score = (len(head['state_writers']), len(head['comparison_blocks']), head['fan_in'])
        stack_ties = [candidate for candidate in stack_candidates if
                      (len(candidate['state_writers']), len(candidate['comparison_blocks']), candidate['fan_in']) == score]
    ambiguous = len(confirmed) > 1 or (confirmed and stack_candidates) or len(stack_ties) > 1
    if ambiguous:
        reason = 'competing_carrier_bindings'
        affected = {(candidate['hub'], candidate['state_slot']) for candidate in stack_ties}
        for item in confirmed + [row for row in stack if (row['hub'], row['carrier']['slot']) in affected]:
            item['status'] = 'ambiguous_routes'
            item.setdefault('counterexamples', []).append(reason)
            item['roles']['F'].update(status='missing', reason=reason)
            if item not in diagnostic:
                diagnostic.append(item)
        structure.update(selected_candidate=None, unresolved=['Competing carrier bindings require D2 disambiguation.'])
        plan.update(candidate_hub=None, probes=[], unresolved=['No unique structure candidate.'])
    elif not analysis.exhausted:
        structure.update(selected_candidate=None, unresolved=['D2 search budget was exhausted.'])
        plan.update(candidate_hub=None, probes=[], unresolved=['D2 search has incomplete coverage.'])
    elif confirmed and not stack_candidates:
        item = confirmed[0]
        hub = item['hub']
        structure['candidates'].append({
            'hub': hub, 'state_carrier': item['carrier'], 'dispatcher_blocks': item['dispatcher_blocks'],
            'execution_entries': item['execution_entries'],
            'state_writers': ordered({point['block'] for point in item['writer_points']}),
            'comparison_blocks': ordered({point['block'] for point in item['comparison_points']}),
            'writer_points': item['writer_points'], 'comparison_points': item['comparison_points'],
            'observation_windows': item['observation_windows'], 'side_effects': item['side_effects'],
            'fan_in': len(analysis.predecessors[hub]), 'observed_visits': analysis.visits[hub],
            'status': 'hypothesis', 'evidence': item['evidence'],
            'rule_hits': [role['rule'] for role in item['roles'].values()], 'counterexamples': item['counterexamples'],
        })
        structure['selected_candidate'] = hub
        structure['unresolved'] = ['Register state and complete side effects require D3–D5 verification.']
        plan.update(candidate_hub=hub, unresolved=['No register state collection probe is available.'])
    structure['d2_composition'] = {
        'version': D2_COMPOSITION_VERSION,
        'recipes': list(recipes),
        'exhausted': analysis.exhausted,
        'bindings': stack + register,
        'diagnostic_regions': diagnostic,
        'limits': {'return_path_depth': PATH_DEPTH, 'search_items_per_pass': LIMIT,
                   'trace_references_per_block_or_edge': 20,
                   'trace_witnesses_may_be_truncated': any(len(refs) == 20 for refs in
                       [*analysis.complete_refs.values(), *analysis.complete_edges.values()])},
    }
    if selected_strategy != STACK_RECIPE:
        structure['strategy'] = selected_strategy
    return structure, plan
