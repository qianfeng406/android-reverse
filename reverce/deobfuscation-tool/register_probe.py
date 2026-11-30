"""Plan and pair ARM64 register observations from D2 comparison-chain facts."""
from bisect import bisect_right
from collections import defaultdict
import re

from d2_rules import GPR, comparison_points, definitions, immediate, is_call, operands
from probe import REQUIRED_ENTRY_WRITE


def successors(block):
    return {edge['target'] for edge in block['successors'] if edge['in_function'] is True
            and edge['kind'] in ('branch', 'fallthrough')}


def plan_register(instructions, cfg, candidate, _probe_plan):
    blocks = {block['start']: block for block in cfg['blocks']}
    register = candidate['state_carrier']['register']
    routing = set(candidate['dispatcher_blocks'])
    starts = [int(start, 16) for start in blocks]
    addresses = list(blocks)
    compare_sites = {point['compare_at'] for point in candidate['comparison_points']}
    rows = defaultdict(list)
    for row in instructions['instructions']:
        index = bisect_right(starts, int(row['module_offset'], 16)) - 1
        if index >= 0 and int(row['module_offset'], 16) < int(blocks[addresses[index]]['end_exclusive'], 16):
            rows[addresses[index]].append(row)

    sources, probes, unsupported = [], [], []
    writers = defaultdict(list)
    for point in candidate['writer_points']:
        writers[point['block']].append(point)
    for source in sorted(set(candidate['state_writers']), key=lambda address: int(address, 16)):
        options = writers[source]
        if len(options) != 1:
            unsupported.append({'source_block': source, 'reason': 'register_writer_path_count',
                                'sites': [point['write_at'] for point in options]})
            continue
        point = options[0]
        path, site = point['path'], point['write_at']
        if (len(path) < 2 or path[0] != source or path[-1] != candidate['hub']
                or len(set(path)) != len(path) or not set(path) <= blocks.keys()
                or any(right not in successors(blocks[left]) for left, right in zip(path, path[1:]))):
            raise ValueError('invalid D2 register writer path: ' + source)
        writes = [(block, row) for block in path[:-1] for row in rows[block]
                  if definitions(row, register) is not None]
        if not writes or writes[-1][1]['module_offset'] != site:
            raise ValueError('D2 register writer is not the final definition: ' + source)
        owner, definition = writes[-1]
        if is_call(definition['mnemonic']) or site in compare_sites:
            unsupported.append({'source_block': source, 'reason': 'unobservable_register_definition',
                                'sites': [site]})
            continue
        sources.append({'source_block': source, 'transfer_site': site, 'location': register,
                        'register': register, 'width': 32, 'decision_site': None,
                        'end_exclusive': blocks[source]['end_exclusive'],
                        'entry': source == addresses[0], 'path': path})
        probes.append({'site': site, 'phase': 'after', 'role': 'state_write', 'block': owner,
                       'source_block': source, 'registers': [register], 'location': register, 'width': 32})

    for point in sorted(candidate['comparison_points'], key=lambda row: int(row['compare_at'], 16)):
        owner, site, branch_at = point['block'], point['compare_at'], point['branch_at']
        matching = [(compare, branch) for name, compare, branch in comparison_points(rows[owner])
                    if name == register and compare['module_offset'] == site and branch['module_offset'] == branch_at]
        if (len(matching) != 1 or owner not in routing or not point['incoming_value_live']
                or branch_at != hex(int(blocks[owner]['end_exclusive'], 16) - 4)):
            raise ValueError('invalid D2 register comparison: ' + site)
        compare, branch = matching[0]
        args = operands(compare)
        if args != point['operands'] or branch['mnemonic'] != point['condition']:
            raise ValueError('D2 register comparison differs from disassembly: ' + site)
        regs = list(dict.fromkeys(arg for arg in args if GPR.fullmatch(arg) or arg in ('sp', 'wsp')))
        probes.append({'site': site, 'phase': 'before', 'role': 'dispatcher_read', 'block': owner,
                       'source_block': None, 'registers': regs, 'location': register, 'width': 32,
                       'branch_at': branch_at, 'condition': point['condition'],
                       'mnemonic': compare['mnemonic'], 'operands': args})
    return sources, probes, unsupported


def check_register_handoff(plan, candidate, cfg):
    blocks = {block['start']: block['end_exclusive'] for block in cfg['blocks']}
    points = {point['compare_at']: point for point in candidate['comparison_points']}
    carrier = candidate['state_carrier']['register']
    probes = {spec['site']: spec for spec in plan['probes'] if spec['role'] == 'dispatcher_read'}
    if (plan['blocks'] != blocks or probes.keys() != points.keys()
            or any(probes[site].get('location') != carrier or any(
                probes[site].get(field) != point[field]
                for field in ('block', 'branch_at', 'condition', 'operands'))
                for site, point in points.items())):
        raise ValueError('register plan/CFG or D2 comparisons mismatch')
    writers = defaultdict(list)
    for point in candidate['writer_points']:
        writers[point['block']].append(point)
    sources = {source['source_block']: source for source in plan['sources']}
    expected = set()
    for start, options in writers.items():
        if len(options) != 1:
            continue
        writer = options[0]
        site = writer['write_at']
        definition = next(item for item in writer['definitions'] if item['write_at'] == site)
        if is_call(definition['mnemonic']) or site in points:
            continue
        expected.add(start)
        spec = sources.get(start)
        if (spec is None or spec['path'] != writer['path'] or spec['transfer_site'] != site
                or spec['register'] != carrier or spec['entry'] != (start == next(iter(blocks)))):
            raise ValueError('register plan/D2 writer mismatch: ' + start)
    if expected != sources.keys():
        raise ValueError('register plan/D2 writers mismatch')


def register_width(register):
    return 32 if register.startswith('w') else 64


def signed(value, width):
    sign = 1 << (width - 1)
    return (value & (sign - 1)) - (value & sign)


def compare_result(spec, values):
    """Evaluate the observed flag-setting instruction and its paired B.cond."""
    op = spec['mnemonic']
    args = spec['operands'][1:] if op in ('adds', 'subs', 'ands') else spec['operands']
    if not 2 <= len(args) <= 3:
        return None
    left, right = args[:2]
    width = register_width(left)
    mask = (1 << width) - 1

    def operand(arg):
        if arg in ('wzr', 'xzr'):
            return 0
        if arg in values:
            return int(values[arg]['hex'], 16)
        return immediate(arg)

    a, b = operand(left), operand(right)
    if a is None or b is None:
        return None
    if len(args) == 3:
        modifier = re.fullmatch(r'(lsl|lsr|asr|ror|[us]xt[bwhx])(?:\s+(#?(?:0x[0-9a-f]+|[0-9]+)))?', args[2])
        if modifier is None:
            return None
        kind, count = modifier.group(1), immediate(modifier.group(2) or '0')
        if count >= width:
            return None
        if kind.endswith(('b', 'h', 'w', 'x')):
            ext = {'b': 8, 'h': 16, 'w': 32, 'x': 64}[kind[-1]]
            b &= (1 << ext) - 1
            b = (signed(b, ext) if kind[0] == 's' else b) << count
        elif kind == 'lsl':
            b <<= count
        elif kind == 'lsr':
            b = (b & mask) >> count
        elif kind == 'asr':
            b = signed(b, width) >> count
        else:
            b = (b >> count) | (b << (width - count))
    a, b = a & mask, b & mask
    if op in ('tst', 'ands'):
        result, carry, overflow = a & b, False, False
    elif op in ('cmn', 'adds'):
        result, carry = (a + b) & mask, a + b > mask
        overflow = bool((~(a ^ b) & (a ^ result)) >> (width - 1))
    elif op in ('cmp', 'subs'):
        result, carry = (a - b) & mask, a >= b
        overflow = bool(((a ^ b) & (a ^ result)) >> (width - 1))
    else:
        return None
    negative, zero = bool(result >> (width - 1)), result == 0
    return {'eq': zero, 'ne': not zero, 'hs': carry, 'cs': carry, 'lo': not carry, 'cc': not carry,
            'mi': negative, 'pl': not negative, 'vs': overflow, 'vc': not overflow,
            'hi': carry and not zero, 'ls': not carry or zero,
            'ge': negative == overflow, 'lt': negative != overflow,
            'gt': not zero and negative == overflow, 'le': zero or negative != overflow}.get(spec['condition'][2:])


def normalize_register_invocation(key, events, plan, candidate, cfg, missing, valid_value, *, register_paths=None):
    """Pair actual samples with contiguous static visits inside one invocation."""
    blocks = {block['start']: block for block in cfg['blocks']}
    starts = list(blocks)
    addresses = [int(start, 16) for start in starts]
    ends = {start: int(block['end_exclusive'], 16) for start, block in blocks.items()}
    specs = {(p['site'], p['role'], p['source_block']): p for p in plan['probes']}
    compares = defaultdict(list)
    for spec in plan['probes']:
        if spec['role'] == 'dispatcher_read':
            compares[spec['block']].append(spec)
    sources = {source['source_block']: source for source in plan['sources']}
    routing, entries = set(candidate['dispatcher_blocks']), set(candidate['execution_entries'])
    entry = next((event for event in events if event['type'] == 'enter'), {})
    module = entry.get('module')
    window = entry.get('window_sources')
    if window is not None and (not isinstance(window, list)
                               or any(not isinstance(source, str) or source not in sources for source in window)):
        raise ValueError('invalid register capture window sources')
    if not module:
        missing = [*missing, 'capture_module']

    def offset(location):
        if (not isinstance(location, dict) or location.get('module') != module
                or location.get('binary_id', plan['binary_id']) != plan['binary_id']):
            return None
        value = location.get('module_offset')
        return int(value, 16) if isinstance(value, str) and re.fullmatch(r'0x[0-9a-f]+', value) else None

    def ref(event):
        return '%s:%s:%s:%s:%s' % (event['type'], *key, event['event_index'])

    visits, router_observations, unpaired, barriers = [], [], [], []
    fragment = None
    for event in events:
        if event['type'] in ('call', 'error', 'boundary', 'truncated', 'lost'):
            barriers.append(event['event_index'])
            fragment = None
        elif event['type'] == 'block':
            loc = event.get('start', {})
            start = offset(loc)
            index = bisect_right(addresses, start) - 1 if start is not None else -1
            owner = starts[index] if index >= 0 and start < ends[starts[index]] and start % 4 == 0 else None
            end = offset(event.get('end_exclusive'))
            valid_span = owner is not None and end is not None and start < end <= ends[owner] and end % 4 == 0
            if valid_span and fragment and owner == fragment['owner'] and fragment['end'] == start:
                visit = fragment['visit']
                visit['end'] = end
                visit['blocks'].append(event)
            else:
                visit = {'owner': owner, 'end': end, 'start': start, 'valid_span': valid_span,
                         'blocks': [event], 'probes': [], 'foreign': start is None}
                visits.append(visit)
            fragment = {'visit': visit, 'owner': owner, 'start': start, 'end': end} if valid_span else None
        elif event['type'] == 'probe':
            spec = specs.get((event.get('site'), event.get('role'), event.get('source_block')))
            if (not spec or 'source_block' not in event or event.get('phase') != spec['phase']
                    or event.get('block') != spec['block']):
                raise ValueError('probe does not match plan')
            if event['role'] == 'dispatcher_read':
                router_observations.append(event)
            site = int(spec['site'], 16)
            if (fragment and fragment['owner'] == spec['block'] and fragment['start'] <= site < fragment['end']):
                fragment['visit']['probes'].append(event)
            else:
                unpaired.append(event)

    records, paired = [], set()
    required_entry = next((source for source in sources.values() if source['entry']
                           and (window is None or source['source_block'] in window)
                           and 'invalid_invocation_boundary' not in missing), None)
    first_visit = next((visit for visit in visits if visit['owner'] is not None), None)
    entry_source = required_entry['source_block'] if required_entry else None
    missed_entry = required_entry is not None and (first_visit is None or first_visit['owner'] != entry_source)
    if missed_entry:
        entry_ref = ref(entry)
        site = required_entry['transfer_site']
        records.append({'id': '%s/%s/%s/%s/1' % (*key, entry_source),
                        'origin': {'source_block': entry_source, 'source_ordinal': 1,
                                   'block_event_ref': None, 'invocation_event_ref': entry_ref},
                        'decision': None,
                        'transfer': {'kind': 'state_write', 'site': site, 'phase': 'after',
                                     'location': required_entry['register'], 'value': None},
                        'route': {'immediate_successor': None, 'eventual_target': None, 'path_refs': [],
                                  'target_event_ref': None, 'target_status': 'unresolved', 'dispatch_reads': []},
                        'quality': {'complete': False, 'ambiguous': False,
                                    'missing': [REQUIRED_ENTRY_WRITE, 'state_write_probe', 'eventual_target', *missing]},
                        'evidence': [entry_ref, 'insn:' + site]})
    ordinals = defaultdict(int)
    first_local = True
    for index, visit in enumerate(visits):
        source = visit['owner']
        if source is None:
            continue
        start = visit['start']
        is_entry_resume = first_local and source in sources and sources[source]['entry']
        first_local = False
        if (source not in sources or (window is not None and source not in window)
                or (start != int(source, 16) and not is_entry_resume)):
            continue
        source_spec = sources[source]
        register = source_spec['register']
        ordinals[source] += 1
        captured_ordinal = ordinals[source]
        ordinal = captured_ordinal + int(missed_entry and source == entry_source)
        quality = list(missing)
        origin = visit['blocks'][0]
        path = source_spec['path']
        origin_idx = origin['event_index']
        barrier = bisect_right(barriers, origin_idx)
        limit = barriers[barrier] if barrier < len(barriers) else float('inf')
        reached = []
        previous = None
        target = None
        target_ref = None
        status = 'unresolved'
        for walk_index in range(index, len(visits)):
            step = visits[walk_index]
            step_idx = step['blocks'][0]['event_index']
            owner = step['owner']
            if step_idx >= limit:
                quality.append('unsupported_call_or_error')
                break
            if owner is None:
                status = 'foreign_module' if step['foreign'] else 'unmapped_block'
                break
            if not step['valid_span']:
                quality.append('invalid_block_span')
                status = 'unmapped_block'
                break
            if previous and (step['start'] != int(owner, 16)
                             or previous['end'] != ends[previous['owner']]
                             or owner not in successors(blocks[previous['owner']])):
                quality.append('route_block_mismatch')
                break
            number = walk_index - index
            if number < len(path):
                if owner != path[number]:
                    quality.append('writer_path_mismatch')
                    break
            elif owner in entries:
                target = owner
                target_ref = ref(step['blocks'][0])
                status = 'observed_candidate_boundary'
                break
            elif owner not in routing:
                break
            reached.append(step)
            previous = step
        if target is None:
            quality.append('eventual_target')

        def values_at(event, spec):
            values = event.get('values')
            if (event.get('read_error') or not isinstance(values, dict) or set(values) != set(spec['registers'])
                    or any(not valid_value(value) or type(value['width']) is not int
                           or value['width'] != register_width(name)
                           for name, value in values.items())):
                return None
            return values

        writes = [event for step in reached[:len(path) - 1] for event in step['probes']
                  if event['role'] == 'state_write' and event.get('source_block') == source
                  and type(event.get('source_ordinal')) is int and event['source_ordinal'] == captured_ordinal
                  and event['event_index'] < limit]
        ambiguous = len(writes) > 1
        value = None
        if len(writes) != 1:
            quality.append('state_write_probe')
        else:
            write = writes[0]
            write_values = values_at(write, specs[(write['site'], write['role'], source)])
            if write_values is None:
                quality.append('state_write_value')
            else:
                value = write_values[register]
        if source == entry_source and visit is first_visit and value is None:
            quality.append(REQUIRED_ENTRY_WRITE)
        evidence = [ref(origin), *map(ref, writes), 'insn:' + source_spec['transfer_site']]
        paired.update(event['event_index'] for event in writes)

        reads, route_refs = [], []
        for i, step in enumerate(reached):
            owner = step['owner']
            if i:
                route_refs.extend(map(ref, step['blocks']))
            if owner not in routing:
                continue
            # Read the expected sites for this particular visit, including repeated router visits.
            by_site = defaultdict(list)
            for event in step['probes']:
                if event['role'] == 'dispatcher_read' and event['event_index'] < limit:
                    by_site[event['site']].append(event)
            successor = reached[i + 1]['owner'] if i + 1 < len(reached) else target
            last_read = writes[0]['event_index'] if len(writes) == 1 else origin_idx
            for compare in compares[owner]:
                observations = by_site[compare['site']]
                if len(observations) != 1:
                    ambiguous |= len(observations) > 1
                    quality.append('dispatcher_read_probe')
                    continue
                event = observations[0]
                values = values_at(event, compare)
                actual = None if values is None else values[register]
                reads.append({'event_ref': ref(event), 'site': event['site'], 'block': owner,
                              'phase': 'before', 'location': register, 'value': actual,
                              'values': {} if values is None else values})
                evidence.extend((ref(event), 'insn:' + compare['site'], 'insn:' + compare['branch_at']))
                if event['event_index'] <= last_read:
                    quality.append('dispatcher_read_order')
                last_read = event['event_index']
                if values is None:
                    quality.append('dispatcher_read_value')
                    continue
                if value is not None and int(value['hex'], 16) != int(actual['hex'], 16):
                    quality.append('dispatcher_read_mismatch')
                if successor is not None:
                    taken = compare_result(compare, values)
                    if taken is None:
                        quality.append('unsupported_dispatcher_comparison')
                    else:
                        edge_kind = 'branch' if taken else 'fallthrough'
                        if not any(edge['kind'] == edge_kind and edge['target'] == successor
                                   for edge in blocks[owner]['successors']):
                            quality.append('dispatcher_branch_mismatch')
        if not reads and not compares.keys() & {step['owner'] for step in reached}:
            quality.append('dispatcher_read_probe')
        next_start = visits[index + 1]['blocks'][0].get('start') if index + 1 < len(visits) else None
        immediate = next_start.get('module_offset') if isinstance(next_start, dict) else None
        if target_ref:
            evidence.append(target_ref)
        origin_info = {'source_block': source, 'source_ordinal': ordinal, 'block_event_ref': ref(origin)}
        if ordinal != captured_ordinal:
            origin_info['capture_source_ordinal'] = captured_ordinal
        record_id = '%s/%s/%s/%s/%s' % (*key, source, ordinal)
        if register_paths is not None and not quality and not ambiguous:
            register_paths[record_id] = [step['owner'] for step in reached] + [target]
        records.append({'id': record_id,
                        'origin': origin_info,
                        'decision': None,
                        'transfer': {'kind': 'state_write', 'site': source_spec['transfer_site'], 'phase': 'after',
                                     'location': register, 'value': value},
                        'route': {'immediate_successor': immediate, 'eventual_target': target, 'path_refs': route_refs,
                                  'target_event_ref': target_ref,
                                  'target_status': status, 'dispatch_reads': reads},
                        'quality': {'complete': not quality and not ambiguous,
                                    'missing': list(dict.fromkeys(quality)), 'ambiguous': ambiguous},
                        'evidence': evidence})
    already_unpaired = {event['event_index'] for event in unpaired}
    unpaired.extend(event for event in events if event['type'] == 'probe' and event['role'] == 'state_write'
                    and event['event_index'] not in paired | already_unpaired)
    return records, router_observations, unpaired
