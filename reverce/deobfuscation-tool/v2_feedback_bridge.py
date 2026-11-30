"""Translate validated stage facts into one V2 issue per earliest actionable cause."""
import json
import re

from cli import read
from cleanup_analysis import KNOWN
from discover import DEFAULT_RULES
from infer import inference_capability_gap
from model_policy import real_behavior_difference
from probe import REGISTER_STRATEGY, digest, probe_capability_gap, selected_structure_id
from register_probe import REQUIRED_ENTRY_WRITE
from v2_quality import file_hash, read_json

STAGES = {'instruction_table': 0, 'static_cfg': 0, 'structure_candidates': 2,
          'probe_plan': 2, 'compiled_probe_plan': 3, 'transition_observations': 3,
          'transition_rules': 4, 'unresolved_rules': 4, 'patch_plan': 5, 'verification_report': 6}
PAIR_ERRORS = {'incomplete_observation', 'observation_transfer_mismatch', 'unverified_observation_guard',
               'unverified_observation_path'}
CONTRADICTIONS = {'observation_conflict', 'dispatcher_read_mismatch'}
DEFINITION_ERRORS = {'missing_flags', 'unsupported_condition', 'movk_unknown_input',
                     'unsupported_load', 'unsupported_store', 'unsupported_instruction',
                     'dispatcher_unknown_condition', 'unsupported_guard_expression', 'nonconstant_state',
                     'unknown_final_register_state', 'unknown_dispatcher_compare_operand',
                     'unsupported_dispatcher_instruction'}
INDEPENDENT_EFFECTS = {'unknown_live_in_effect', 'unknown_dispatch_memory', 'unknown_memory_access',
                       'unsafe_dispatch_instruction', 'unknown_successor_effect',
                       'unknown_register_live_in_effect', 'unknown_register_live_in_successor',
                       'unsafe_register_dispatch_instruction'}


class StageArtifactError(ValueError):
    def __init__(self, name, exists, detail):
        super().__init__(detail)
        self.name = name
        self.exists = exists


def issue_for(out, stage):
    if type(stage) is not int or stage not in range(2, 7):
        raise ValueError('feedback requires D2–D6')
    bid, data = None, {}

    def get(name):
        if name not in data:
            try:
                data[name] = read(out, name, bid)['data']
            except (ValueError, TypeError, KeyError, OSError) as exc:
                raise StageArtifactError(name, (out/(name+'.json')).is_file(), str(exc)) from exc
        return data[name]

    def make(root, evidence, *, earliest=stage, quality='complete', sources=(), tried=(),
             options=(), exhausted=False, affects=True, retest=False, upstream=None,
             capability_gap=None, excluded_rules=()):
        facts = {ref: evidence[ref] for ref in sorted(evidence)}
        issue = {
            'stage': stage, 'earliest_stage': earliest, 'root_cause': root, 'quality': quality,
            'sources': sorted(set(sources)), 'evidence_refs': list(facts), 'evidence': facts,
            'evidence_version': digest({'binary_id': bid, 'root_cause': root, 'evidence': facts}),
            'script_budget_remaining': 1, 'script_options': list(options), 'tried_actions': list(tried),
            'strategies_exhausted': exhausted, 'affects_proof_or_quality': affects,
            'independent_retest': retest,
            'available_probe_sites': [ref[5:] for ref in facts if ref.startswith('insn:')],
        }
        if upstream:
            issue['upstream_issue'] = upstream
        if capability_gap:
            issue['capability_gap'] = capability_gap
        if excluded_rules:
            issue['excluded_rules'] = list(excluded_rules)
        return issue

    def option(action, expected_fact):
        return {'id': action, 'action': action, 'cost': 1, 'expected_fact': expected_fact}

    def slice_for(sources, details, evidence):
        instructions, cfg = get('instruction_table'), get('static_cfg')
        if instructions['function'] != cfg['function'] or instructions['source_sha256'] != cfg['source_sha256']:
            raise StageArtifactError('static_cfg', True, 'instruction/CFG identity mismatch')
        spans = [(int(block['start'], 16), int(block['end_exclusive'], 16)) for block in cfg['blocks']
                 if block['start'] in sources]
        sites = set(re.findall(r'0x[0-9a-f]+', str(details)))
        relevant = [row for row in instructions['instructions'] if row['module_offset'] in sites
                    or any(lower <= int(row['module_offset'], 16) < upper for lower, upper in spans)]
        relevant.sort(key=lambda row: row['module_offset'] not in sites)
        for row in relevant[:32]:
            evidence['insn:'+row['module_offset']] = {key: row[key] for key in ('mnemonic', 'operands')}
        return evidence

    def complete_records(observed):
        return [row for row in observed['records'] if row.get('quality', {}).get('complete') is True
                and not row['quality'].get('ambiguous')]

    def record_sample(observed, evidence, sources, issues):
        wanted = {row.get('observation_id') for row in issues}
        records = [row for row in complete_records(observed) if row['id'] in wanted
                   or row.get('origin', {}).get('source_block') in sources]
        records.sort(key=lambda row: row['id'] not in wanted)
        for row in records[:4]:
            evidence['observation:'+row['id']] = {key: row.get(key) for key in
                                                ('origin', 'decision', 'transfer', 'route', 'quality')}
        return evidence

    def source_rows(rows):
        return {row['source_block'] for row in rows if row.get('source_block')}

    def check_d3(structure):
        compiled = get('compiled_probe_plan')
        probes = get('probe_plan')
        if (compiled['structure_id'] != selected_structure_id(structure, bid)
                or structure['selected_candidate'] != probes['candidate_hub']):
            raise StageArtifactError('compiled_probe_plan', True, 'current D2 differs from compiled D3')
        if compiled.get('strategy') == REGISTER_STRATEGY and compiled['cfg_id'] != digest(get('static_cfg')):
            raise StageArtifactError('compiled_probe_plan', True, 'current CFG differs from compiled D3')
        return compiled

    def check_observations(compiled, observed):
        if (any(compiled[key] != observed[key] for key in ('plan_id', 'structure_id', 'function'))
                or compiled.get('strategy', 'stack_slot_v1') != observed.get('strategy', 'stack_slot_v1')):
            raise StageArtifactError('transition_observations', True, 'D3 observations differ from compiled plan')

    def entry_write_issue(observed):
        if observed.get('strategy') != REGISTER_STRATEGY:
            return None
        records = [row for row in observed['records'] if REQUIRED_ENTRY_WRITE in row['quality']['missing']]
        if not records:
            return None
        evidence = {'d3:entry_write': {
            'plan_id': observed['plan_id'], 'capture_source': observed['capture_source'],
            'missing_count': len(records), 'complete_count': len(complete_records(observed)),
            'occurrences': [{'origin': row['origin'], 'site': row['transfer']['site']} for row in records[:4]],
        }}
        return make('entry_write_unobserved', evidence, earliest=3, quality='entry_write_unobserved',
                    sources=[row['origin']['source_block'] for row in records], options=[option(
                        'recollect', 'Start Stalker at a controlled caller before it invokes the unhooked '
                        'target and collect the after-write sample at the original entry definition.')])

    def direct_route_facts(row, *, paired=False):
        compare = row['comparison_points'][:2 if paired else 4]
        windows = [{**window, 'evidence': window['evidence'] if len(window['evidence']) <= 6
                    else window['evidence'][:4] + window['evidence'][-2:]}
                   for window in row['observation_windows'][:1 if paired else 2]]
        observed_sources = {window['source'] for window in windows}
        remaining = sorted(row['writer_points'], key=lambda point: (
            point['block'] not in observed_sources, -int(point['write_at'], 16)))
        representatives = {}
        for point in remaining:
            representatives.setdefault(point['block'], point)
        selected = list(representatives.values()) + [point for point in remaining
                                                       if point is not representatives[point['block']]]
        writers = [{'block': point['block'], 'write_at': point['write_at'],
                    'definitions': [part['write_at'] for part in point.get('definitions', [])[:1 if paired else 2]],
                    'overwritten_definitions': [part['write_at'] for part in
                                                point.get('overwritten_definitions', [])[:1 if paired else 2]]}
                   for point in selected[:2 if paired else 3]]
        sources = {row['hub'], *observed_sources, *(point['block'] for point in compare + writers)}
        return sources, {
            'hub': row['hub'], 'carrier': row['carrier'], 'comparison_points': compare,
            'writer_points': writers, 'observation_windows': windows,
            'counterexamples': row['counterexamples'][:6],
            'side_effects': row['side_effects'][:4 if paired else 6],
            'roles': {role: {'status': fact['status'], 'reason': fact['reason']}
                      for role, fact in row.get('roles', {}).items()},
            'unresolved_fact': ('path-specific reaching definitions and competing interpretations'
                                if row['status'] == 'unexplained_route' else 'which binding explains the route'),
            'question': ('Which definitions reach the branch-setting comparisons, and which '
                         'observation distinguishes the competing interpretations of the state?'),
        }

    def direct_route_issue(rows, evidence, exhausted, rules):
        sources = set()
        details = []
        for index, row in enumerate(rows):
            blocks, facts = direct_route_facts(row, paired=len(rows) > 1)
            sources.update(blocks)
            details.append(facts)
            evidence['d2:direct_route' if index == 0 else 'd2:competing_route'] = facts
            for window in facts['observation_windows']:
                for ref in window['evidence']:
                    context = {'source': window['source'], 'hub': window['hub']}
                    contexts = evidence.setdefault(ref, [])
                    if context not in contexts:
                        contexts.append(context)
        slice_for(sources, details, evidence)
        return make(rows[0]['status'], evidence, sources=sources, tried=['registered_structure_checks'],
                    exhausted=exhausted, excluded_rules=rules)

    def issue_d2(structure):
        candidates = structure['candidates']
        missing_rules = sorted(set(DEFAULT_RULES)-set(structure['rules_enabled']))
        evidence = {'artifact:structure_candidates': {'selected': structure['selected_candidate'],
                                                      'candidate_count': len(candidates)}}
        composition = structure.get('d2_composition')
        if composition and any(row.get('state_carrier', {}).get('kind') == 'register'
                               and row['hub'] == structure['selected_candidate'] for row in candidates):
            return None
        if candidates:
            def score(row):
                return (len(row['state_writers']), len(row['comparison_blocks']), row['fan_in'])
            tied = [row for row in candidates if score(row) == score(candidates[0])]
            if len({(row['hub'], row.get('state_slot')) for row in tied}) == 1 and (
                    structure['selected_candidate'] == tied[0]['hub']):
                return None
        if missing_rules:
            evidence['d2:registered_options'] = missing_rules
            return make('registered_rules_not_tried', evidence, options=[
                option('use_registered_rule', 'Rerun structure checks with all registered rules enabled.')])
        if composition:
            evidence['d2:composition'] = {
                'version': composition.get('version'), 'recipes': composition['recipes'],
                'exhausted': composition['exhausted'], 'selector': structure.get('strategy'),
                'input_identity': structure.get('d2_input_identity'),
            }
            diagnostics = composition['diagnostic_regions']
            ambiguous = [row for row in diagnostics if row['status'] == 'ambiguous_routes']
            relevant = ambiguous[:2]
            if not relevant and not candidates:
                relevant = [row for row in diagnostics if row['status'] == 'unexplained_route'][:1]
            if relevant:
                return direct_route_issue(relevant, evidence, composition['exhausted'],
                                          sorted(structure['rules_enabled']))
        if candidates:
            sources = {row['hub'] for row in tied}
            for index, row in enumerate(tied[:4]):
                evidence['d2:candidate:%d' % index] = {key: row[key] for key in
                    ('hub', 'state_slot', 'state_carrier', 'state_writers', 'comparison_blocks', 'counterexamples')
                    if key in row}
            return make('ambiguous_routes', slice_for(sources, tied[:4], evidence),
                        sources=sources, tried=['registered_structure_checks'],
                        exhausted=composition['exhausted'] if composition else True,
                        excluded_rules=sorted(structure['rules_enabled']) if composition else ())

        # A positive indirect-route witness needs multiple observed predecessors and targets.
        edges = [row for row in structure['observed_graph']['observed_transitions'] if row.get('event_evidence')]
        incoming, outgoing = {}, {}
        for row in edges:
            incoming.setdefault(row['target'], []).append(row)
            outgoing.setdefault(row['source'], []).append(row)
        blocks = get('static_cfg')['blocks']
        focus = next((row['start'] for row in blocks
                      if len(incoming.get(row['start'], [])) >= 2 and len(outgoing.get(row['start'], [])) >= 2
                      and any(edge['kind'] == 'indirect_unresolved' for edge in row['successors'])), None)
        if focus is None:
            return make('no_supported_structure', evidence, quality='complete' if composition else 'unknown',
                        exhausted=composition['exhausted'] if composition else False, affects=False)
        for index, row in enumerate(incoming[focus][:4] + outgoing[focus][:4]):
            evidence['d2:route:%d' % index] = {'source': row['source'], 'target': row['target'],
                                              'representative': row['event_evidence'][0]}
        return make('unexplained_route', slice_for({focus}, [], evidence), sources=[focus],
                    tried=['registered_structure_checks'],
                    exhausted=composition['exhausted'] if composition else True,
                    excluded_rules=sorted(structure['rules_enabled']) if composition else ())

    def issue_d3(structure):
        if structure['selected_candidate'] is not None:
            gap = probe_capability_gap(structure)
            if gap:
                if get('probe_plan')['candidate_hub'] != gap['hub']:
                    raise StageArtifactError('probe_plan', True, 'D2 candidate/probe plan mismatch')
                evidence = {'d3:probe_capability': dict(gap, structure_id=selected_structure_id(structure, bid))}
                return make('probe_capability_missing', evidence, sources=[gap['hub']],
                            exhausted=True, capability_gap=gap)
        compiled = check_d3(structure)
        observed = get('transition_observations') if (out/'transition_observations.json').is_file() else None
        if observed is not None:
            check_observations(compiled, observed)
            entry_issue = entry_write_issue(observed)
            if entry_issue:
                return entry_issue
            if not complete_records(observed):
                evidence = {'artifact:transition_observations': {
                    'diagnostics': observed['diagnostics'][:6], 'unpaired_count': len(observed['unpaired_events']),
                    'complete_count': 0}}
                return make('invalid_probe_windows', evidence, quality='lost_events')
        strategy = compiled.get('strategy', 'stack_slot_v1')
        unsupported = compiled.get('unsupported', [])
        if unsupported and (observed is not None or strategy != REGISTER_STRATEGY):
            sources = source_rows(unsupported)
            evidence = {'artifact:compiled_probe_plan': {'plan_id': compiled['plan_id'], 'unsupported': unsupported[:8]},
                        'd3:structure': {'hub': structure['selected_candidate'], 'structure_id': compiled['structure_id']}}
            return make('unsupported_probe', slice_for(sources, unsupported[:8], evidence), sources=sources,
                        tried=[strategy], exhausted=True)
        if observed is None:
            evidence = {'artifact:compiled_probe_plan': {'plan_id': compiled['plan_id'], 'strategy': strategy,
                        'hub': structure['selected_candidate']}}
            return make('probe_capture_required', evidence,
                        options=[option('recollect', 'Collect same-occurrence state and route observations.')])
        return None

    def issue_d4(structure):
        compiled, observed = check_d3(structure), get('transition_observations')
        check_observations(compiled, observed)
        entry_issue = entry_write_issue(observed)
        if entry_issue:
            return entry_issue
        gap = inference_capability_gap(structure, observed.get('strategy', 'stack_slot_v1'))
        if gap:
            records = complete_records(observed)
            evidence = {'artifact:transition_observations': {'plan_id': observed['plan_id'],
                        'structure_id': observed['structure_id'], 'capture_source': observed['capture_source'],
                        'complete_count': len(records)}}
            if not records:
                return make('incomplete_rule_observations', evidence, earliest=3, quality='lost_events')
            evidence['d4:inference_capability'] = gap
            return make('inference_capability_missing', evidence, sources=[gap['hub']],
                        affects=False, exhausted=True, capability_gap=gap)
        rules, unresolved = get('transition_rules'), get('unresolved_rules')
        d4_names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_observations')
        if (any(rules[key] != unresolved[key] or rules[key] != observed[key]
                for key in ('function', 'plan_id', 'structure_id'))
                or rules.get('input_hashes') != unresolved.get('input_hashes')
                or rules.get('input_hashes') != {key: digest(get(key)) for key in d4_names}):
            raise StageArtifactError('transition_rules', True, 'D4 evidence dependencies changed')
        rows = unresolved['unresolved']
        if not rows:
            return None
        sources = source_rows(rows)
        evidence = {'artifact:unresolved_rules': rows[:8]}
        reasons = {row['reason'].split(':', 1)[0] for row in rows}
        if 'probe_plan_unsupported' in reasons:
            probe_issue = issue_d3(structure)
            return make('upstream_probe_gap', evidence, earliest=3, sources=sources,
                        upstream=probe_issue['evidence_version'] if probe_issue else
                        digest({'binary_id': bid, 'stage': 3, 'plan_id': compiled['plan_id']}))
        absent = source_rows([row for row in rows if row['reason'] == 'missing_observation'])
        if absent:
            return make('incomplete_rule_observations', evidence, earliest=3,
                        quality='wrong_sample_phase', sources=absent)
        if reasons & PAIR_ERRORS or not complete_records(observed):
            return make('incomplete_rule_observations', evidence, earliest=3, quality='lost_events', sources=sources)
        if reasons & CONTRADICTIONS:
            path = out/'v2_d4_retest.json'
            if path.is_file():
                retest = read_json(path)
                other = retest.get('transition_observations', {})
                repeated = retest.get('unresolved_rules', {})
                same = {(row.get('source_block'), row['reason']) for row in rows if row['reason'] in CONTRADICTIONS}
                by_id = {row['id']: row for row in complete_records(other)} if 'records' in other else {}
                other_hash = other.get('capture_source', {}).get('sha256')
                current_runs = {str(key[0]) for key in observed.get('capture_ids',[]) if key}
                other_runs = {str(key[0]) for key in other.get('capture_ids',[]) if key}
                independently = (retest.get('attempt_id') and other_hash
                                 and other_hash != observed['capture_source'].get('sha256')
                                 and current_runs and other_runs and current_runs.isdisjoint(other_runs)
                                 and other.get('plan_id') == compiled['plan_id']
                                 and other.get('structure_id') == compiled['structure_id']
                                 and not other.get('diagnostics') and repeated.get('plan_id') == compiled['plan_id'])
                conflict = next((row for row in repeated.get('unresolved', [])
                                 if (row.get('source_block'), row.get('reason')) in same
                                 and row.get('observation_id') in by_id), None)
                if independently and conflict:
                    evidence['d4:retest'] = {'attempt_id': retest['attempt_id'], 'conflict': conflict,
                                             'observation': by_id[conflict['observation_id']]}
                    return make('reproduced_contradiction', slice_for(sources, rows, record_sample(
                        observed, evidence, sources, rows)), earliest=4, sources=sources, tried=['same_input_retest'],
                        exhausted=True, retest=True)
            return make('retry_rule_contradiction', record_sample(observed, evidence, sources, rows),
                        earliest=3, sources=sources, options=[
                            option('recollect', 'Independently reproduce the conflicting condition and route.')])
        if reasons & DEFINITION_ERRORS:
            return make('unknown_relevant_definition', slice_for(sources, rows, record_sample(
                observed, evidence, sources, rows)), earliest=4, sources=sources, tried=['registered_inference'],
                exhausted=True)
        return make('unsupported_inference', evidence, earliest=4, quality='unknown', sources=sources)

    def issue_d5(structure):
        plan, rules = get('patch_plan'), get('transition_rules')
        names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_rules')
        if plan['input_hashes'] != {key: digest(get(key)) for key in names} or plan['plan_id'] != rules['plan_id']:
            raise StageArtifactError('patch_plan', True, 'D5 patch plan inputs changed')
        rows = plan['unresolved']
        if not rows:
            qa_path = out/'v2_quality_report.json'
            if stage == 5 and qa_path.is_file():
                qa = read_json(qa_path)
                failed_target = any(row.get('reason_code') == 'quality_limit_exceeded'
                                    and row.get('metric') == 'reachable_state_slot_writes'
                                    for row in qa.get('issues', []))
                if (qa.get('artifact_hashes', {}).get('patch_plan') == digest(plan) and failed_target):
                    after = qa['quality']['after_cleanup']
                    cleanup = [row for row in plan.get('cleanup', {}).get('unresolved', [])
                               if row['reason'] in {'unknown_instruction_effect', 'unknown_memory_access'}]
                    if after.get('reachable_state_slot_reads') == 0 and cleanup:
                        report = get('verification_report')
                        if qa['artifact_hashes'].get('verification_report') == digest(report):
                            evidence = {'cleanup:blocked_state_writes': {
                                'count': len(cleanup), 'sample': cleanup[:6], 'after_cleanup': after}}
                            for site in (row.get('site') for row in cleanup[:6] if row.get('site')):
                                evidence['cleanup:site:'+site] = 'reachable state write retained by effect audit'
                            unknown = (row for node in report.get('reachable_graph', {}).get('nodes', [])
                                       for row in node['instructions'] if row['mnemonic'] not in KNOWN
                                       and not row['mnemonic'].startswith('b.'))
                            for index, row in enumerate(unknown):
                                if index == 8:
                                    break
                                evidence['insn:'+row['module_offset']] = {key: row[key] for key in
                                                                          ('mnemonic','operands')}
                            return make('unknown_cleanup_effect', evidence, tried=['registered_cleanup_audit'],
                                        exhausted=True)
            return None
        evidence = {'artifact:patch_plan': {'plan_id': plan['plan_id'], 'unresolved': rows[:8]}}
        sources = source_rows(rows)
        upstream = issue_d4(structure)
        if upstream is not None:
            return make('upstream_rule_gap', evidence, earliest=upstream['earliest_stage'], sources=sources,
                        upstream=upstream.get('upstream_issue', upstream['evidence_version']))
        if any(row['reason'].split(':', 1)[0] in INDEPENDENT_EFFECTS for row in rows):
            return make('independent_side_effect', slice_for(sources, rows, evidence), earliest=5, sources=sources,
                        tried=['registered_template_and_effect_audit'], exhausted=True)
        return make('required_patch_unresolved', evidence, earliest=5, quality='unknown', sources=sources)

    def issue_d6(structure):
        plan, report = get('patch_plan'), get('verification_report')
        try:
            patched = file_hash(report['patched_binary_path'])
        except OSError:
            patched = None
        if report['plan_hash'] != digest(plan) or patched != report['patched_sha256'] or not report['rollback_ok']:
            raise StageArtifactError('verification_report', True, 'D6 plan, copied bytes or rollback mismatch')
        upstream = issue_d5(structure)
        if upstream is not None:
            return make('upstream_patch_gap', {'artifact:verification_report': report['status']},
                        earliest=upstream['earliest_stage'],
                        upstream=upstream.get('upstream_issue', upstream['evidence_version']))
        behavior = report['behavior']
        if report['static_checks'].get('reachable_dispatcher_blocks') != 0:
            return make('dispatcher_still_reachable', {'artifact:verification_report': report['static_checks']},
                        earliest=5, quality='unknown')
        if report['status'] == 'passed' and behavior.get('status') == 'passed':
            return None
        cases = behavior.get('cases', [])
        evidence = {'artifact:verification_report': {'status': report['status'],
                    'behavior_status': behavior.get('status'), 'patched_sha256': patched}}
        runner_error = [behavior.get('reason', '')]
        runner_error.extend(row.get(side, {}).get('stderr', '') for row in cases for side in ('original','patched'))
        if any(marker in str(error).lower() for error in runner_error
               for marker in ('device offline', 'no devices', 'no device', 'device not found')):
            return make('behavior_device_unavailable', evidence, quality='device_unavailable')
        bad = [row for row in cases if real_behavior_difference(row)] if behavior.get('status') == 'failed' else []
        if not bad:
            unknown = next((row for row in cases
                            if (row.get('observable_comparison') or {}).get('status') == 'unknown'), None)
            if unknown is not None:
                comparison = unknown['observable_comparison']
                evidence['d6:unmeasured_observables'] = {
                    'input': unknown.get('input'), 'record_errors': comparison['record_errors'],
                    'fields': [field for field, item in comparison['fields'].items() if item['status'] == 'unknown']}
                return make('observable_measurement_missing', evidence, quality='not_run')
            return make('behavior_runner_incomplete', evidence, quality='not_run')
        # Keep the minimal input and bounded stderr. Full runner logs stay in their artifact.
        case = bad[0]
        evidence['d6:original'] = behavior_case(case)
        retest_path = out/'v2_d6_retest.json'
        if retest_path.is_file():
            retest = read_json(retest_path)
            other = retest.get('verification_report', {})
            if (retest.get('attempt_id') and all(other.get(key) == report[key] for key in
                    ('original_sha256', 'patched_sha256', 'plan_hash'))):
                match = next((row for row in other.get('behavior', {}).get('cases', [])
                              if real_behavior_difference(row) and behavior_case(row) == behavior_case(case)), None)
                if match is not None:
                    evidence['d6:retest'] = {'attempt_id': retest['attempt_id'], 'case': behavior_case(match)}
                    return make('reproduced_behavior_difference', evidence, tried=['runner_retest'],
                                exhausted=True, retest=True)
        return make('retest_behavior_difference', evidence, options=[
            option('retest', 'Reproduce the same output mismatch using the same binary hashes and input.')])

    try:
        bid = read(out, 'binary_manifest')['binary_id']
        structure = get('structure_candidates')
        return {2: issue_d2, 3: issue_d3, 4: issue_d4, 5: issue_d5, 6: issue_d6}[stage](structure)
    except StageArtifactError as exc:
        return make('artifact_missing_or_stale', {'artifact:'+exc.name: str(exc)},
                    earliest=STAGES[exc.name], quality='stale_identity' if exc.exists else 'not_run')


def behavior_case(case):
    def outcome(key):
        row = case[key]
        return {'exit_code': row['exit_code'], 'return_value': row.get('return_value'),
                'stderr': row.get('stderr', '')[:240]}
    result = {'input': case.get('input'), 'original': outcome('original'), 'patched': outcome('patched')}
    comparison = case.get('observable_comparison') or {}
    if comparison.get('status') == 'different':
        differences = {field: row for field, row in comparison['fields'].items() if row['status'] == 'different'}
        sample = {field: {side: json.dumps(row[side], sort_keys=True)[:240] for side in ('original', 'patched')}
                  for field, row in list(differences.items())[:4]}
        result['observable_differences'] = {'field_count': len(differences), 'sample': sample,
                                            'sha256': digest(differences)}
    return result
