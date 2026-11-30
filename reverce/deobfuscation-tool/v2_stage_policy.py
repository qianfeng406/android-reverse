"""Deterministic scheduling for one evidence-linked V2 issue."""

RECOVERY = {
    'stale_identity': 'refresh_inputs',
    'missing_boundary': 'recollect',
    'lost_events': 'recollect',
    'wrong_sample_phase': 'recollect',
    'truncated': 'recollect',
    'device_unavailable': 'recover_runner',
    'not_run': 'run_checks',
}
SEMANTIC = {
    2: {'unexplained_route', 'ambiguous_routes'},
    3: {'unsupported_probe', 'ambiguous_condition_source'},
    4: {'unknown_relevant_definition', 'reproduced_contradiction'},
    5: {'independent_side_effect', 'unknown_cleanup_effect'},
    6: {'reproduced_behavior_difference'},
}
SCRIPT_ACTIONS = {'use_registered_rule', 'query_window', 'recollect', 'recompile',
                  'retest', 'run_checks', 'recover_runner', 'refresh_inputs'}


def decide_issue(issue):
    stage, root = issue.get('stage'), issue.get('root_cause')
    if type(stage) is not int or stage not in range(8) or not isinstance(root, str) or not root.strip():
        raise ValueError('issue requires a D0–D7 stage and stable root_cause')
    earliest = issue.get('earliest_stage', stage)
    if type(earliest) is not int or not 0 <= earliest <= stage:
        raise ValueError('invalid earliest_stage')
    tried = issue.get('tried_actions', [])
    refs = issue.get('evidence_refs', [])
    sources = issue.get('sources', [])
    for values in (tried, refs, sources):
        if not isinstance(values, list) or any(not isinstance(x, str) or not x for x in values):
            raise ValueError('issue references, sources and tried actions must be string lists')
    quality = issue.get('quality', 'unknown')
    if not isinstance(quality, str):
        raise ValueError('quality must be a reason code or complete')
    budget = issue.get('script_budget_remaining', 0)
    if type(budget) is not int or budget < 0:
        raise ValueError('invalid script budget')
    result = dict(stage=stage, earliest_stage=earliest, root_cause=root, quality=quality,
                  sources=sources, tried_actions=tried, evidence_refs=refs,
                  script_budget_remaining=budget)

    def action(value, reason, **details):
        return dict(result, action=value, reason_code=reason, **details)

    if quality in RECOVERY:
        if budget:
            return action(RECOVERY[quality], quality)
        return action('pending', 'script_budget_exhausted')
    if issue.get('handoff_ready') is True:
        return action('handoff', 'stage_ready')
    if root == 'probe_capability_missing' and stage == 3 and quality == 'complete':
        gap = issue.get('capability_gap')
        if not isinstance(gap, dict) or gap.get('required_capability') != 'collect_state_writes_and_route_reads':
            raise ValueError('D3 capability issue requires the missing probe operation')
        return action('pending', root, capability_gap=gap)
    if root == 'inference_capability_missing' and stage == 4 and quality == 'complete':
        gap = issue.get('capability_gap')
        if not isinstance(gap, dict) or gap.get('required_capability') != 'infer_state_transition_rules':
            raise ValueError('D4 capability issue requires the missing inference operation')
        return action('pending', root, capability_gap=gap)
    upstream = issue.get('upstream_issue')
    if upstream is not None:
        if not isinstance(upstream, str) or not upstream.strip() or earliest >= stage:
            raise ValueError('upstream_issue requires a stable ID from an earlier stage')
        return action('reuse_issue', 'upstream_issue', upstream_issue=upstream)
    options = issue.get('script_options', [])
    if not isinstance(options, list):
        raise ValueError('invalid script options')
    for row in options:
        if (not isinstance(row, dict) or row.get('action') not in SCRIPT_ACTIONS
                or not isinstance(row.get('id'), str) or not row['id']
                or type(row.get('cost')) is not int or row['cost'] < 1
                or not isinstance(row.get('expected_fact'), str) or not row['expected_fact'].strip()):
            raise ValueError('script options require an action, id, cost and expected_fact')
    eligible = [row for row in options if row['id'] not in tried]
    if eligible:
        best = min(eligible, key=lambda row: (row['cost'], row['id']))
        if best['cost'] > budget:
            return action('pending', 'script_budget_exhausted')
        return action(best['action'], 'distinguishing_script_action', selected_option=best)
    version = issue.get('evidence_version')
    if quality != 'complete' or not refs or not isinstance(version, str) or not version.strip():
        return action('pending', 'missing_valid_evidence')
    if root not in SEMANTIC.get(stage, set()) or issue.get('affects_proof_or_quality') is not True:
        return action('pending', 'no_supported_semantic_issue')
    if root.startswith('reproduced_') and issue.get('independent_retest') is not True:
        return action('pending', 'independent_retest_required')
    if issue.get('strategies_exhausted') is not True:
        return action('pending', 'strategy_checks_required')
    return action('diagnose', 'semantic_issue')
