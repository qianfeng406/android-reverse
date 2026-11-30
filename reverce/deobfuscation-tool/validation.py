"""Structural checks for version 1 artifacts."""
import re
from probe import REGISTER_STRATEGY, REQUIRED_ENTRY_WRITE, digest, valid_value

def validate(kind, data, binary_id):
    def require(ok, message):
        if not ok: raise ValueError('invalid %s: %s' % (kind, message))
    def offset(value): return isinstance(value, str) and re.fullmatch(r'0x[0-9a-f]+', value) is not None
    def refs(value): return isinstance(value, list) and bool(value) and all(isinstance(x,str) and x for x in value)
    def carrier_register(value): return isinstance(value, str) and re.fullmatch(r'w(?:[12]?\d|30)', value) is not None
    def context_register(value): return isinstance(value, str) and re.fullmatch(r'(?:[wx](?:[12]?\d|30)|w?sp)', value) is not None
    def context_value(register, value):
        return (context_register(register) and valid_value(value) and type(value['width']) is int
                and value['width'] == (32 if register.startswith('w') else 64))
    require(isinstance(data, dict), 'data')
    if kind == 'binary_manifest':
        require(data.get('sha256') == binary_id and isinstance(data.get('filename'),str) and bool(data['filename']), 'manifest')
    elif kind == 'instruction_table':
        items=data.get('instructions'); require(isinstance(data.get('function'),str) and isinstance(items,list) and bool(items), 'instructions')
        previous = -1
        for x in items:
            require(isinstance(x,dict) and offset(x.get('module_offset')) and isinstance(x.get('mnemonic'),str) and isinstance(x.get('operands'),str) and re.fullmatch(r'[0-9a-f]{8}',x.get('bytes','')) is not None and refs(x.get('evidence')), 'instruction')
            address=int(x['module_offset'],16); require(address > previous and address % 4 == 0, 'instruction order/alignment'); previous=address
    elif kind == 'static_cfg':
        blocks=data.get('blocks'); require(isinstance(data.get('function'),str) and isinstance(blocks,list) and bool(blocks), 'blocks')
        starts=set(); previous=-1
        for b in blocks:
            require(isinstance(b,dict) and offset(b.get('start')) and offset(b.get('end_exclusive')) and isinstance(b.get('successors'),list) and refs(b.get('evidence')), 'block')
            start=int(b['start'],16); end=int(b['end_exclusive'],16); require(start > previous and start % 4 == 0 and end > start and end % 4 == 0, 'block bounds/order'); previous=start; starts.add(b['start'])
        for b in blocks:
            for edge in b['successors']:
                require(isinstance(edge,dict) and edge.get('kind') in ('branch','fallthrough','indirect_unresolved','call','call_unresolved','call_return') and (edge.get('target') is None or offset(edge['target'])) and edge.get('in_function') in (True,False,None), 'edge')
                if edge.get('in_function') is True: require(edge['target'] in starts, 'edge target is not a leader')
    elif kind == 'raw_trace':
        runs=data.get('runs'); require(isinstance(runs,list) and bool(runs) and isinstance(data.get('missing_fields'),list), 'runs')
        seen=set()
        for r in runs:
            require(isinstance(r,dict) and all(k in r for k in ('run_id','thread_id','invocation_id','input','return_value','events')) and isinstance(r['input'],int) and isinstance(r['return_value'],int) and isinstance(r['events'],list), 'run')
            key=(r['run_id'],r['thread_id'],r['invocation_id']); require(key not in seen, 'duplicate invocation'); seen.add(key)
            for i,e in enumerate(r['events'],1):
                require(isinstance(e,dict) and e.get('event_index') == i and e.get('type') in ('block','call','ret') and refs(e.get('evidence')), 'event')
                for field in ('start','end','location','target'):
                    addr=e.get(field)
                    if addr is None: continue
                    require(isinstance(addr,dict), 'address')
                    if 'module_offset' in addr:
                        require(offset(addr['module_offset']), 'module offset')
                        if 'binary_id' in addr: require(addr['binary_id'] == binary_id, 'address binary')
                        else: require(isinstance(addr.get('module'),str), 'address module')
                    else: require(offset(addr.get('absolute')), 'absolute address')
    elif kind == 'structure_candidates':
        require(isinstance(data.get('rules_enabled'),list) and isinstance(data.get('observed_graph'),dict) and isinstance(data.get('candidates'),list) and isinstance(data.get('unresolved'),list), 'structure')
        require(data.get('strategy') is None or isinstance(data['strategy'],str), 'structure strategy')
        require(isinstance(data['observed_graph'].get('nodes'),list) and isinstance(data['observed_graph'].get('observed_transitions'),list), 'graph')
        nodes={x.get('start') for x in data['observed_graph']['nodes'] if isinstance(x,dict)}
        require(all(offset(x) for x in nodes), 'graph nodes')
        for edge in data['observed_graph']['observed_transitions']:
            require(isinstance(edge,dict) and edge.get('source') in nodes and edge.get('target') in nodes
                    and isinstance(edge.get('count'),int) and edge['count'] > 0 and edge.get('direct_cfg_edge') is None
                    and isinstance(edge.get('event_evidence'),list), 'observed edge')

        def points(row, fields, key):
            records = row.get(key)
            require(isinstance(records, list) and all(
                isinstance(point, dict) and point.get('block') in nodes
                and all(offset(point.get(field)) for field in fields) for point in records), key)
            return {point['block'] for point in records}

        def check_binding(row):
            require(isinstance(row, dict) and row.get('hub') in nodes
                    and isinstance(row.get('recipe'), str) and row.get('status') in
                    ('supported', 'refuted', 'unexplained_route', 'ambiguous_routes', 'equivalent_return_region'),
                    'composition binding')
            carrier = row.get('carrier')
            require(isinstance(carrier, dict), 'carrier')
            if carrier.get('kind') == 'register':
                require(carrier.get('width') == 32 and isinstance(carrier.get('register'), str)
                        and re.fullmatch(r'w(?:[12]?\d|30)', carrier['register']) is not None, 'register carrier')
            else:
                require(carrier.get('kind') == 'stack_slot' and isinstance(carrier.get('slot'), str)
                        and carrier.get('width') in (None, 8, 16, 32, 64, 128), 'stack carrier')
            roles = row.get('roles')
            require(isinstance(roles, dict) and set(roles) == set('ABCDEF')
                    and all(isinstance(fact, dict) and isinstance(fact.get('rule'), str)
                            and isinstance(fact.get('type'), str) and fact.get('status') in
                            ('satisfied', 'refuted', 'missing', 'not_applicable')
                            and (fact.get('reason') is None or isinstance(fact.get('reason'), str))
                            and (fact.get('evidence') == [] or refs(fact.get('evidence')))
                            for fact in roles.values()), 'composition roles')
            require(row['status'] != 'supported' or all(fact['status'] == 'satisfied'
                                                       for fact in roles.values()), 'supported binding roles')
            writers = points(row, ('write_at',), 'writer_points')
            comparisons = points(row, ('compare_at', 'branch_at'), 'comparison_points')
            windows = row.get('observation_windows')
            require(isinstance(windows, list) and all(
                isinstance(window, dict) and window.get('source') in writers
                and window.get('hub') == row['hub'] and isinstance(window.get('path'), list)
                and len(window['path']) >= 2 and window['path'][0] == window['source']
                and window['path'][-1] == row['hub'] and all(block in nodes for block in window['path'])
                and refs(window.get('evidence')) and len(window['evidence']) >= 3 for window in windows),
                'return observation windows')
            require(isinstance(row.get('side_effects'), list) and all(offset(site) for site in row['side_effects']),
                    'side effects')
            require(row.get('evidence') == [] or refs(row.get('evidence')), 'binding evidence')
            return writers, comparisons, windows

        composition = data.get('d2_composition')
        supported = {}
        if composition is not None:
            require(isinstance(composition, dict) and isinstance(composition.get('version'), str)
                    and refs(composition.get('recipes')) and type(composition.get('exhausted')) is bool
                    and all(isinstance(composition.get(key), list) for key in ('bindings', 'diagnostic_regions')),
                    'composition')
            for binding in composition['bindings']:
                writers, comparisons, windows = check_binding(binding)
                require(binding['recipe'] in composition['recipes'], 'unselected binding recipe')
                if binding['status'] == 'supported' and binding['carrier']['kind'] == 'register':
                    require(len(writers) >= 2 and len(comparisons) >= 2 and windows, 'register proof')
                    supported[(binding['hub'], binding['carrier']['register'])] = binding
            for region in composition['diagnostic_regions']:
                writers, comparisons, windows = check_binding(region)
                capable_witness = (len(comparisons) >= 2 and writers and windows
                                   if region['carrier']['kind'] == 'register'
                                   else region['status'] == 'ambiguous_routes')
                require(capable_witness and isinstance(region.get('counterexamples'), list)
                        and all(isinstance(reason, str) for reason in region['counterexamples']),
                        'direct route witness')
        if 'd2_input_identity' in data:
            require(isinstance(data['d2_input_identity'], str)
                    and re.fullmatch(r'[0-9a-f]{64}', data['d2_input_identity']) is not None, 'D2 input identity')
        for candidate in data['candidates']:
            require(isinstance(candidate,dict) and candidate.get('hub') in nodes and candidate.get('status') == 'hypothesis'
                    and isinstance(candidate.get('dispatcher_blocks'),list)
                    and refs(candidate.get('evidence')) and isinstance(candidate.get('state_writers'),list), 'candidate')
            require(all(x in nodes for x in candidate['dispatcher_blocks']+candidate['state_writers']), 'candidate blocks')
            if 'state_carrier' not in candidate:
                require(isinstance(candidate.get('state_slot'), str), 'stack candidate')
                continue
            carrier = candidate['state_carrier']
            require('state_slot' not in candidate and isinstance(carrier, dict)
                    and isinstance(carrier.get('register'), str), 'register candidate')
            binding = supported.get((candidate['hub'], carrier['register']))
            require(binding is not None and len(supported) == 1 and carrier == binding['carrier']
                    and composition['exhausted']
                    and candidate['hub'] == data.get('selected_candidate')
                    and sum(isinstance(c, dict) and c.get('hub') == candidate['hub']
                            for c in data['candidates']) == 1,
                    'register candidate without distinct selected proof')
            require(isinstance(binding.get('dispatcher_blocks'), list)
                    and isinstance(binding.get('execution_entries'), list)
                    and all(block in nodes for block in binding['execution_entries'])
                    and all(candidate.get(key) == binding.get(key) for key in
                            ('writer_points', 'comparison_points', 'observation_windows', 'side_effects',
                             'evidence', 'dispatcher_blocks', 'execution_entries')),
                    'register handoff facts differ from binding')
            require(candidate['state_writers'] == sorted({point['block'] for point in binding['writer_points']},
                                                        key=lambda value: int(value, 16))
                    and candidate.get('comparison_blocks') == sorted(
                        {point['block'] for point in binding['comparison_points']}, key=lambda value: int(value, 16)),
                    'register handoff source or route blocks')
        require(data.get('selected_candidate') is None or data['selected_candidate'] in {x['hub'] for x in data['candidates']}, 'selection')
    elif kind == 'probe_plan':
        require(data.get('candidate_hub') is None or offset(data['candidate_hub']), 'candidate hub')
        require(isinstance(data.get('probes'),list) and isinstance(data.get('unresolved'),list), 'probes')
        for probe in data['probes']:
            require(isinstance(probe,dict) and all(offset(probe.get(k)) for k in ('source_block','condition_at','state_write_at')) and refs(probe.get('evidence')), 'probe')
    elif kind == 'compiled_probe_plan':
        require(data.get('binary_id') == binary_id and isinstance(data.get('function'),str), 'identity')
        require(all(re.fullmatch(r'[0-9a-f]{64}',data.get(k,'')) for k in ('structure_id','plan_id')), 'plan hashes')
        require(data['plan_id'] == digest({k:v for k,v in data.items() if k != 'plan_id'}), 'plan content hash')
        require(data.get('strategy') in (None,'stack_slot_v1',REGISTER_STRATEGY) and isinstance(data.get('unsupported'),list), 'strategy')
        require(isinstance(data.get('sources'),list) and bool(data['sources']) and isinstance(data.get('probes'),list) and bool(data['probes']), 'plan entries')
        for source in data['sources']:
            require(isinstance(source,dict) and offset(source.get('source_block')) and offset(source.get('transfer_site')) and isinstance(source.get('location'),str), 'source')
        require(len({x['source_block'] for x in data['sources']}) == len(data['sources']), 'duplicate source block')
        for probe in data['probes']:
            require(isinstance(probe,dict) and offset(probe.get('site')) and probe.get('role') in ('state_write','decision','dispatcher_read') and isinstance(probe.get('registers'),list), 'probe')
        if data.get('strategy') == REGISTER_STRATEGY:
            blocks = data.get('blocks')
            require(isinstance(data.get('cfg_id'), str) and re.fullmatch(r'[0-9a-f]{64}', data['cfg_id'])
                    and isinstance(blocks, dict) and bool(blocks)
                    and all(offset(start) and offset(end) and int(start, 16) < int(end, 16)
                            for start, end in blocks.items()), 'register CFG identity')
            sources = {source['source_block']: source for source in data['sources']}
            for start, source in sources.items():
                path = source.get('path')
                require(carrier_register(source.get('register')) and source.get('width') == 32
                        and source.get('register') == source['location']
                        and isinstance(source.get('entry'), bool) and source.get('decision_site') is None
                        and isinstance(path, list) and len(path) >= 2 and path[0] == start
                        and all(offset(block) and block in blocks for block in path)
                        and len(path) == len(set(path)) and source.get('end_exclusive') == blocks[start],
                        'register source')
            writes, reads = set(), set()
            for probe in data['probes']:
                owner, source, site = probe.get('block'), probe.get('source_block'), probe['site']
                register, regs = probe.get('location'), probe['registers']
                require(offset(owner) and owner in blocks and int(owner, 16) <= int(site, 16) < int(blocks[owner], 16)
                        and carrier_register(register) and probe.get('width') == 32
                        and all(context_register(reg) for reg in regs)
                        and len(regs) == len(set(regs)) and register in regs, 'register probe position or context')
                if probe['role'] == 'state_write':
                    require(offset(source) and source in sources and source not in writes and probe.get('phase') == 'after'
                            and sources[source]['transfer_site'] == site and sources[source]['register'] == register
                            and owner in sources[source]['path'][:-1] and regs == [register], 'register write probe')
                    writes.add(source)
                else:
                    branch, condition, operands = probe.get('branch_at'), probe.get('condition'), probe.get('operands')
                    require(probe['role'] == 'dispatcher_read' and probe.get('phase') == 'before'
                            and 'source_block' in probe and source is None and site not in reads
                            and probe.get('mnemonic') in ('cmp', 'cmn', 'tst', 'subs', 'adds', 'ands')
                            and isinstance(condition, str) and re.fullmatch(r'b\.[a-z]{2}', condition)
                            and offset(branch) and int(site, 16) < int(branch, 16) == int(blocks[owner], 16) - 4
                            and isinstance(operands, list) and all(isinstance(arg, str) for arg in operands)
                            and regs == list(dict.fromkeys(arg for arg in operands if context_register(arg))),
                            'register dispatcher probe')
                    reads.add(site)
            require(writes == sources.keys() and reads, 'register probes cover every planned source and route')
    elif kind == 'transition_observations':
        require(isinstance(data.get('function'),str) and isinstance(data.get('capture_ids'),list) and isinstance(data.get('records'),list) and isinstance(data.get('unpaired_events'),list) and isinstance(data.get('diagnostics'),list), 'observation')
        require(data.get('strategy','stack_slot_v1') in ('stack_slot_v1',REGISTER_STRATEGY), 'strategy')
        require(all(re.fullmatch(r'[0-9a-f]{64}',data.get(k,'')) for k in ('structure_id','plan_id')), 'observation hashes')
        require(isinstance(data.get('capture_source'),dict) and isinstance(data['capture_source'].get('path'),str) and re.fullmatch(r'[0-9a-f]{64}',data['capture_source'].get('sha256','')), 'capture source')
        require(isinstance(data.get('router_observations'),list), 'router observations')
        require(isinstance(data.get('plan_unsupported',[]),list), 'unsupported plan items')
        require(bool(data['records']), 'no observed source executions')
        ids=set()
        for record in data['records']:
            require(isinstance(record,dict) and isinstance(record.get('id'),str) and record['id'] not in ids, 'record id')
            ids.add(record['id'])
            require(isinstance(record.get('origin'),dict) and offset(record['origin'].get('source_block')), 'origin')
            require(isinstance(record.get('transfer'),dict) and record['transfer'].get('kind') in ('state_write','direct_branch','indirect_branch','call_return_target','unknown'), 'transfer')
            require(isinstance(record.get('route'),dict) and isinstance(record.get('quality'),dict) and isinstance(record.get('evidence'),list), 'route/quality/evidence')
            require(isinstance(record['quality'].get('complete'),bool) and isinstance(record['quality'].get('missing'),list) and isinstance(record['quality'].get('ambiguous'),bool), 'quality')
            if data.get('strategy') == REGISTER_STRATEGY:
                transfer, route, quality = record['transfer'], record['route'], record['quality']
                register, value = transfer.get('location'), transfer.get('value')
                origin = record['origin']
                require(type(origin.get('source_ordinal')) is int and origin['source_ordinal'] > 0
                        and refs(record['evidence']),
                        'register source occurrence')
                if origin.get('block_event_ref') is None:
                    invocation_ref = origin.get('invocation_event_ref')
                    require(origin['source_ordinal'] == 1 and isinstance(invocation_ref, str)
                            and invocation_ref.startswith('enter:') and invocation_ref in record['evidence']
                            and value is None and not quality['complete'] and not quality['ambiguous']
                            and route.get('target_status') == 'unresolved'
                            and all(route.get(field) is None for field in (
                                'immediate_successor', 'eventual_target', 'target_event_ref'))
                            and route.get('path_refs') == [] and route.get('dispatch_reads') == []
                            and REQUIRED_ENTRY_WRITE in quality['missing'], 'missing register entry occurrence')
                else:
                    require(isinstance(origin['block_event_ref'], str), 'register source block ref')
                require(transfer['kind'] == 'state_write' and transfer.get('phase') == 'after'
                        and offset(transfer.get('site')) and carrier_register(register)
                        and (value is None or context_value(register, value)), 'register transfer')
                reads = route.get('dispatch_reads')
                require(isinstance(reads, list) and isinstance(route.get('path_refs'), list)
                        and all(isinstance(ref, str) for ref in route['path_refs'])
                        and (route.get('eventual_target') is None or offset(route['eventual_target']))
                        and route.get('target_status') in ('observed_candidate_boundary', 'unresolved',
                                                           'unmapped_block', 'foreign_module'), 'register route')
                for read in reads:
                    require(isinstance(read, dict) and offset(read.get('site')) and offset(read.get('block'))
                            and read.get('phase') == 'before' and read.get('location') == register
                            and isinstance(read.get('event_ref'), str) and isinstance(read.get('values'), dict)
                            and read.get('value') == read['values'].get(register)
                            and all(context_value(name, item) for name, item in read['values'].items()),
                            'register dispatcher observation')
                if quality['complete']:
                    require(not quality['missing'] and not quality['ambiguous'] and value is not None and reads
                            and route.get('target_status') == 'observed_candidate_boundary'
                            and offset(route.get('eventual_target'))
                            and isinstance(route.get('target_event_ref'), str)
                            and route['target_event_ref'] in record['evidence']
                            and all(read.get('value') is not None
                                    and int(read['value']['hex'], 16) == int(value['hex'], 16) for read in reads),
                            'complete record requires corroborating register observations')
    elif kind == 'transition_rules':
        require(isinstance(data.get('function'),str) and isinstance(data.get('rules'),list), 'rules')
        require(isinstance(data.get('strategy','stack_slot_v1'),str), 'strategy')
        require(all(re.fullmatch(r'[0-9a-f]{64}',data.get(k,'')) for k in ('structure_id','plan_id')), 'rule hashes')
        register_rules = data.get('strategy') == REGISTER_STRATEGY
        if register_rules:
            require(data.get('binary_id') == binary_id and data.get('input_hashes') is not None,
                    'register rule identity')
        if data.get('input_hashes') is not None:
            require(isinstance(data['input_hashes'],dict) and set(data['input_hashes']) == {'instruction_table','static_cfg','structure_candidates','transition_observations'} and all(re.fullmatch(r'[0-9a-f]{64}',x) for x in data['input_hashes'].values()), 'rule input hashes')
        for rule in data['rules']:
            require(isinstance(rule,dict) and offset(rule.get('source_block')) and isinstance(rule.get('alternatives'),list) and isinstance(rule.get('unresolved'),list), 'rule')
            if 'state_location' in rule:
                require(rule['state_location'] is None if rule.get('transfer_kind') == 'return' else isinstance(rule['state_location'],str), 'rule state location')
            for alt in rule['alternatives']:
                require(isinstance(alt,dict) and alt.get('status') in ('observed','static_proven','observed_and_static_proven','unresolved','contradicted') and isinstance(alt.get('observation_ids'),list) and isinstance(alt.get('instruction_refs'),list), 'alternative')
                if alt.get('route_path') is not None:
                    require(isinstance(alt['route_path'],list) and bool(alt['route_path']) and all(offset(x) for x in alt['route_path']) and alt['route_path'][-1] == alt.get('target_block'), 'alternative route')
                if register_rules and rule.get('transfer_kind') == 'state_write':
                    register = rule.get('state_location')
                    path, route = rule.get('writer_path'), alt.get('route_path')
                    state = alt.get('state_ast')
                    require(carrier_register(register) and isinstance(path, list) and len(path) >= 2
                            and all(offset(node) for node in path) and path[0] == rule['source_block']
                            and len(path) == len(set(path)) and offset(rule.get('transfer_site'))
                            and isinstance(route, list) and len(route) >= 2 and route[0] == path[-1]
                            and alt.get('guard_ast') == {'op': 'const', 'width': 1, 'hex': '0x1'}
                            and context_value(register, state) and state.get('op') == 'const'
                            and refs(alt['instruction_refs'])
                            and all(isinstance(ref, str) for ref in alt['observation_ids'])
                            and (alt['status'] != 'observed_and_static_proven' or bool(alt['observation_ids'])),
                            'register transition proof')
                    facts = alt.get('comparison_facts')
                    require(isinstance(facts, list) and bool(facts), 'register comparison facts')
                    steps = {node: (index, successor)
                             for index, (node, successor) in enumerate(zip(route, route[1:]))}
                    index = -1
                    for fact in facts:
                        require(isinstance(fact, dict) and isinstance(fact.get('block'), str)
                                and fact['block'] in steps, 'register comparison route block')
                        step, successor = steps[fact['block']]
                        values, definitions = fact.get('values'), fact.get('operand_refs')
                        require(index < step and fact.get('successor') == successor
                                and offset(fact.get('site')) and offset(fact.get('branch_at'))
                                and isinstance(fact.get('condition'), str) and fact['condition'].startswith('b.')
                                and isinstance(fact.get('mnemonic'), str) and type(fact.get('taken')) is bool
                                and refs(fact.get('operands')) and isinstance(values, dict)
                                and register in values and all(context_value(name, value)
                                                               for name, value in values.items())
                                and isinstance(definitions, dict) and definitions.keys() == values.keys()
                                and all(refs(items) for items in definitions.values()),
                                'register comparison fact')
                        index = step
    elif kind == 'unresolved_rules':
        require(isinstance(data.get('function'),str) and isinstance(data.get('unresolved'),list), 'unresolved')
        require(isinstance(data.get('strategy','stack_slot_v1'),str), 'strategy')
        require(all(re.fullmatch(r'[0-9a-f]{64}',data.get(k,'')) for k in ('structure_id','plan_id')), 'unresolved hashes')
        if data.get('strategy') == REGISTER_STRATEGY:
            require(data.get('binary_id') == binary_id and data.get('input_hashes') is not None,
                    'unresolved register rule identity')
        if data.get('input_hashes') is not None:
            require(isinstance(data['input_hashes'],dict) and set(data['input_hashes']) == {'instruction_table','static_cfg','structure_candidates','transition_observations'} and all(re.fullmatch(r'[0-9a-f]{64}',x) for x in data['input_hashes'].values()), 'unresolved input hashes')
    elif kind == 'patch_plan':
        require(data.get('binary_id') == binary_id and isinstance(data.get('function'),str), 'identity')
        register_patch = data.get('strategy') == 'arm64_register_direct_edges_v1'
        require((register_patch or data.get('strategy') == 'arm64_direct_edges_v1')
                and re.fullmatch(r'[0-9a-f]{64}',data.get('plan_id','')) is not None, 'strategy or plan')
        hashes=data.get('input_hashes')
        require(isinstance(hashes,dict) and set(hashes) == {'instruction_table','static_cfg','structure_candidates','transition_rules'} and all(re.fullmatch(r'[0-9a-f]{64}',x) for x in hashes.values()), 'input hashes')
        require(isinstance(data.get('entries'),list) and isinstance(data.get('unresolved'),list), 'entries')
        sources=set(); sites=set()
        for entry in data['entries']:
            require(isinstance(entry,dict) and offset(entry.get('source_block')) and entry.get('kind') in ('entry','single','conditional','return') and entry.get('status') in ('ready','unresolved') and isinstance(entry.get('targets'),list) and isinstance(entry.get('patches'),list) and isinstance(entry.get('audit'),dict) and isinstance(entry.get('evidence_refs'),list), 'entry')
            require(entry['source_block'] not in sources, 'duplicate source'); sources.add(entry['source_block'])
            require(all(offset(x) for x in entry['targets']), 'targets')
            if entry['status'] == 'ready': require(entry['audit'].get('passed') is True and bool(entry['patches']), 'ready audit')
            if register_patch:
                require(entry['kind'] in ('entry', 'single') and len(entry['patches']) == 1
                        and len(entry['targets']) == 1, 'register edge template')
            for patch in entry['patches']:
                require(isinstance(patch,dict) and offset(patch.get('site')) and patch.get('kind') in ('b','b.cond') and offset(patch.get('target')) and re.fullmatch(r'[0-9a-f]{8}',patch.get('old_bytes','')) is not None and re.fullmatch(r'[0-9a-f]{8}',patch.get('new_bytes','')) is not None, 'patch')
                if register_patch:
                    require(patch['kind'] == 'b' and patch['target'] == entry['targets'][0], 'register direct branch')
                require(patch['site'] not in sites, 'overlapping site'); sites.add(patch['site'])
        cleanup=data.get('cleanup')
        if cleanup is not None:
            require(isinstance(cleanup,dict) and cleanup.get('version') == 1 and isinstance(cleanup.get('entries'),list) and isinstance(cleanup.get('unresolved'),list), 'cleanup schema')
            cs={}
            for patch in cleanup['entries']:
                require(isinstance(patch,dict) and offset(patch.get('site')) and patch.get('kind') in ('nop','invert_cond','trampoline_nop','dead_state_store','dead_register_write') and all(re.fullmatch(r'[0-9a-f]{8}',patch.get(k,'')) for k in ('old_bytes','new_bytes')) and isinstance(patch.get('reason'),str), 'cleanup patch')
                if register_patch:
                    require(patch['kind'] != 'dead_state_store', 'register cleanup cannot remove a store')
                require(patch['site'] not in cs, 'duplicate cleanup site'); cs[patch['site']]=patch
            for patch in cs.values():
                if patch['kind'] in ('invert_cond','trampoline_nop'):
                    pair=cs.get(patch.get('paired_site'))
                    require(pair is not None and pair.get('paired_site')==patch['site'] and {patch['kind'],pair['kind']}=={'invert_cond','trampoline_nop'}, 'cleanup pair')
                    if patch['kind']=='invert_cond': require(offset(patch.get('target')) and isinstance(patch.get('condition'),str), 'cleanup branch')
            require(all(isinstance(x,dict) and isinstance(x.get('reason'),str) and (x.get('site') is None or offset(x['site'])) for x in cleanup['unresolved']), 'cleanup unresolved')
    elif kind == 'verification_report':
        require(isinstance(data.get('function'),str) and all(re.fullmatch(r'[0-9a-f]{64}',data.get(k,'')) for k in ('plan_hash','original_sha256','patched_sha256')), 'identity')
        require(data['original_sha256'] == binary_id and isinstance(data.get('patched_binary_path'),str), 'binary path')
        require(isinstance(data.get('static_checks'),dict) and isinstance(data.get('rollback_ok'),bool) and isinstance(data.get('behavior'),dict), 'checks')
        require(data.get('status') in ('passed','failed','not_run'), 'status')
    elif kind == 'rule_reviews':
        require(re.fullmatch(r'[0-9a-f]{64}',data.get('rules_hash','')) and isinstance(data.get('reviews'),list), 'review identity')
        from rule_review import validate_review
        for item in data['reviews']:
            require(isinstance(item,dict) and item.get('adapter') in ('replay','codex_exec') and isinstance(item.get('request'),dict) and item['request'].get('binary_id') == binary_id, 'review')
            validate_review(item['request'],item.get('proposal'))
    elif kind == 'model_diagnostic_reviews':
        from model_diagnostics import validate_diagnostic
        reviews=data.get('reviews')
        require(isinstance(reviews,list), 'reviews')
        hashes=set()
        for item in reviews:
            require(isinstance(item,dict) and item.get('adapter') in ('replay','codex_exec')
                    and item.get('status') in ('proposed','model_failed') and isinstance(item.get('request'),dict), 'review')
            request=item['request']
            require(request.get('binary_id') == binary_id and request.get('stage') in range(2,7)
                    and isinstance(request.get('evidence_refs'),list), 'request identity')
            if item['adapter'] == 'codex_exec':
                require(isinstance(item.get('model'),dict) and isinstance(item['model'].get('name'),str)
                        and isinstance(item['model'].get('reasoning_effort'),str), 'model identity')
            identity=digest(request)
            require(item.get('request_hash') == identity and identity not in hashes, 'request hash')
            hashes.add(identity)
            if item['status'] == 'proposed': validate_diagnostic(request,item.get('proposal'))
            else: require(isinstance(item.get('error'),str) and bool(item['error']), 'model error')
    elif kind == 'model_proposal':
        require(isinstance(data.get('request'),dict) and isinstance(data.get('proposal'),dict) and data.get('adapter') in ('replay','codex_exec'), 'proposal')
        from model_adapter import validate_proposal
        require(data['request'].get('binary_id') == binary_id, 'proposal binary')
        validate_proposal(data['request'], data['proposal'])
    else: raise ValueError('unsupported artifact kind: ' + kind)
