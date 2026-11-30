"""V2 issue feedback and required final review for a frozen local candidate."""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

import tomli

from apply_verify import compare_observables, observable_fields
from cli import read
from discover import DEFAULT_RULES
from probe import digest, selected_structure_id
from v2_review import dispatch
from v2_stage_policy import decide_issue

HERE = Path(__file__).resolve().parent
STAGE_ARTIFACTS = (
    (0, 'binary_manifest'), (0, 'instruction_table'), (0, 'static_cfg'),
    (2, 'structure_candidates'), (2, 'probe_plan'),
    (3, 'compiled_probe_plan'), (3, 'transition_observations'),
    (4, 'transition_rules'), (4, 'unresolved_rules'),
    (5, 'patch_plan'), (6, 'verification_report'),
)
METRICS = ('reachable_blocks', 'reachable_non_nop_instructions',
           'reachable_state_slot_reads', 'reachable_state_slot_writes')
QUALITY_LIMITS = {'max_' + key for key in METRICS}
PATH_CHECK_METHODS = ('unicorn_fixture_origin_sequence', 'unicorn_memory_access_sequence')


def read_json(path):
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not isinstance(data, dict):
        raise ValueError('expected an object in %s' % path)
    return data


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as temp:
        name = temp.name
        json.dump(report, temp, ensure_ascii=True, indent=2)
        temp.write('\n')
    try:
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def file_hash(path):
    sha = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b''):
            sha.update(chunk)
    return sha.hexdigest()


def temporary_rules(targets):
    rows = targets.get('temporary_rules', [])
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('temporary_rules must be a list of at most eight rules')
    result, regression_refs = {}, set()
    for row in rows:
        if (not isinstance(row, dict) or not isinstance(row.get('rule_id'), str)
                or not row['rule_id'].strip() or row['rule_id'] in result
                or type(row.get('address_specific')) is not bool):
            raise ValueError('temporary rules require unique IDs and explicit address_specific')
        regressions = row.get('regressions', [])
        if not isinstance(regressions, list) or len(regressions) > 32:
            raise ValueError('regressions must be a list of at most 32 checks')
        positives, negatives = set(), set()
        for check in regressions:
            if (not isinstance(check, dict) or not isinstance(check.get('sample'), str)
                    or not check['sample'].strip()
                    or check.get('kind') not in ('positive', 'negative')
                    or type(check.get('passed')) is not bool
                    or not isinstance(check.get('evidence_ref'), str) or not check['evidence_ref'].strip()):
                raise ValueError('regressions require sample, kind, passed and evidence_ref')
            ref = check['evidence_ref']
            if not ref.startswith('regression:') or ref in regression_refs:
                raise ValueError('regression evidence requires a unique regression: reference')
            regression_refs.add(ref)
            if check['passed']:
                (positives if check['kind'] == 'positive' else negatives).add(check['sample'])
        result[row['rule_id']] = {'rule_id': row['rule_id'], 'address_specific': row['address_specific'],
                                  'regressions': regressions,
                                  'regressions_complete': bool(positives and negatives
                                                               and len(positives | negatives) >= 2
                                                               and all(check['passed'] for check in regressions))}
    return list(result.values())


def memory_case_matches(case):
    if (not isinstance(case, dict) or type(case.get('input')) is not int
            or not -(1 << 31) <= case['input'] < (1 << 32)):
        return False
    trace = case.get('original_memory_sha256')
    accesses = case.get('original_accesses')
    output = case.get('original_output')
    return (isinstance(trace, str) and re.fullmatch(r'[0-9a-f]{64}', trace) is not None
            and trace == case.get('patched_memory_sha256')
            and type(accesses) is int and accesses > 0
            and type(case.get('patched_accesses')) is int and accesses == case['patched_accesses']
            and isinstance(output, str) and re.fullmatch(r'(?:[0-9a-f]{2})+', output) is not None
            and output == case.get('patched_output')
            and 'original_error' not in case and 'patched_error' not in case
            and 'first_difference' in case and case['first_difference'] is None)


def build_quality(out, patched_binary=None, targets=None):
    targets = targets or {}
    for key in set(targets) & QUALITY_LIMITS:
        if type(targets[key]) is not int or targets[key] < 0:
            raise ValueError('invalid quality limit ' + key)
    required_inputs = targets.get('required_inputs', [])
    if not isinstance(required_inputs, list) or any(type(x) is not int for x in required_inputs):
        raise ValueError('required_inputs must be a list of integers')
    required_fields = observable_fields({'observable_fields': targets.get('required_observable_fields', [])})
    required_method = targets.get('required_path_check_method')
    if required_method is not None and required_method not in PATH_CHECK_METHODS:
        raise ValueError('unknown required_path_check_method')
    required_runner = targets.get('runner_profile')
    if required_runner not in (None, 'device', 'emulator'):
        raise ValueError('runner_profile must be device or emulator')
    allowed = QUALITY_LIMITS | {'required_inputs', 'required_observable_fields', 'runner_profile',
                                'temporary_rules', 'require_path_check', 'required_path_check_method'}
    if set(targets) - allowed or type(targets.get('require_path_check', False)) is not bool:
        raise ValueError('unknown or invalid quality target')
    rules_for_review = temporary_rules(targets)
    issues, hashes, data = [], {}, {}
    binary_id = None

    def check(condition, stage, reason, **details):
        if not condition:
            issues.append(dict(earliest_stage=stage, reason_code=reason, **details))
        return condition

    for stage, name in STAGE_ARTIFACTS:
        try:
            artifact = read(out, name, binary_id)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            issues.append(dict(earliest_stage=stage, reason_code='invalid_artifact', artifact=name, detail=str(exc)))
        else:
            if name == 'binary_manifest':
                binary_id = artifact['binary_id']
            data[name] = artifact['data']
            hashes[name] = digest(artifact['data'])
    report = {'schema_version': 1, 'binary_id': binary_id, 'artifact_hashes': hashes,
              'issues': issues, 'quality_targets': targets}
    if issues:
        return report, None

    _, instructions, cfg, structure, probes, compiled, observed, rules, unresolved, plan, verified = (
        data[name] for _, name in STAGE_ARTIFACTS)
    function = instructions['function']
    check(instructions['source_sha256'] == cfg['source_sha256'] and cfg['function'] == function,
          0, 'static_identity_mismatch')
    if check(bool(structure['selected_candidate']) and structure['selected_candidate'] == probes['candidate_hub'],
             2, 'invalid_selected_structure'):
        check(compiled['structure_id'] == selected_structure_id(structure, binary_id),
              3, 'compiled_plan_structure_mismatch')
    keys = ('function', 'structure_id', 'plan_id')
    check(compiled['function'] == function and compiled['binary_id'] == binary_id
          and all(compiled[k] == observed[k] for k in keys)
          and compiled.get('strategy', 'stack_slot_v1') == observed.get('strategy', 'stack_slot_v1'),
          3, 'probe_observation_identity_mismatch')
    d4_names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_observations')
    check(all(rules[k] == unresolved[k] == observed[k] for k in keys)
          and rules.get('strategy', 'stack_slot_v1') == observed.get('strategy', 'stack_slot_v1')
          and rules.get('input_hashes') == unresolved.get('input_hashes') == {k: hashes[k] for k in d4_names},
          4, 'inference_input_mismatch')
    check(not unresolved['unresolved'], 4, 'unresolved_transitions', count=len(unresolved['unresolved']))
    d5_names = ('instruction_table', 'static_cfg', 'structure_candidates', 'transition_rules')
    check(plan['binary_id'] == binary_id and plan['function'] == function
          and plan['plan_id'] == rules['plan_id']
          and plan['input_hashes'] == {k: hashes[k] for k in d5_names},
          5, 'patch_plan_input_mismatch')
    check(not plan['unresolved'], 5, 'unresolved_required_patches', count=len(plan['unresolved']))
    entries = plan['entries']
    check(bool(entries) and all(e.get('status') == 'ready' and e.get('audit', {}).get('passed') is True
                                for e in entries), 5, 'required_patch_audit_incomplete')
    check(verified['function'] == function and verified['plan_hash'] == hashes['patch_plan']
          and verified['original_sha256'] == binary_id, 6, 'verification_input_mismatch')
    patched = Path(patched_binary or verified['patched_binary_path'])
    try:
        actual_hash = file_hash(patched)
    except OSError:
        actual_hash = None
    check(actual_hash == verified['patched_sha256'] and actual_hash != binary_id,
          6, 'patched_binary_missing_or_changed', patched_binary=str(patched))
    checks = verified['static_checks']
    cleanup = plan.get('cleanup', {})
    cleanup_entries = cleanup.get('entries', [])
    check(verified['rollback_ok'] is True and checks.get('reachable_dispatcher_blocks') == 0
          and checks.get('patch_count') == sum(len(e['patches']) for e in entries)
          and checks.get('cleanup_patch_count', 0) == len(cleanup_entries), 6, 'static_or_rollback_check_failed')

    behavior = verified['behavior']
    runner = behavior.get('runner_spec') or {}
    if not isinstance(runner, dict):
        runner = {}
    try:
        fields = observable_fields(runner)
    except ValueError as exc:
        fields = []
        check(False, 6, 'observable_configuration_invalid', detail=str(exc))
    missing_fields = [field for field in required_fields if field not in fields]
    check(not missing_fields, 6, 'required_observable_fields_missing', fields=missing_fields)
    cases = behavior.get('cases', [])
    if not isinstance(cases, list):
        cases = []
    matched, observable_cases = [], []
    for case in cases:
        if not isinstance(case, dict):
            continue
        original, repaired = case.get('original', {}), case.get('patched', {})
        comparable_outputs = isinstance(original, dict) and isinstance(repaired, dict)
        observable_match = True
        if fields and comparable_outputs:
            comparison = compare_observables(original.get('stdout'), repaired.get('stdout'), fields)
            observable_cases.append(comparison)
            exact = check(comparison == case.get('observable_comparison'),
                          6, 'observable_report_mismatch', input=case.get('input'))
            unknown = [field for field, row in comparison['fields'].items() if row['status'] == 'unknown']
            different = [field for field, row in comparison['fields'].items() if row['status'] == 'different']
            check(not unknown, 6, 'observable_measurement_missing', input=case.get('input'), fields=unknown)
            check(not different, 6, 'observable_fields_differ', input=case.get('input'), fields=different)
            observable_match = exact and comparison['status'] == 'match'
        if (comparable_outputs and observable_match and case.get('match') is True
                and original.get('exit_code') == repaired.get('exit_code') == 0
                and type(original.get('return_value')) is int
                and type(repaired.get('return_value')) is int
                and original['return_value'] == repaired.get('return_value')
                and original.get('stderr') == repaired.get('stderr')):
            matched.append(case)
    check(behavior.get('status') != 'not_run' and bool(cases), 6, 'required_behavior_not_run')
    check(verified['status'] == behavior.get('status') == 'passed' and len(matched) == len(cases),
          6, 'behavior_verification_incomplete')
    missing_inputs = [value for value in required_inputs if value not in [case.get('input') for case in matched]]
    check(not missing_inputs, 6, 'required_behavior_inputs_missing', inputs=missing_inputs)
    planned_inputs = runner.get('inputs')
    if planned_inputs is not None:
        check(isinstance(planned_inputs, list) and planned_inputs == [case.get('input') for case in matched],
              6, 'behavior_cases_do_not_match_runner_inputs')
    runner_command = [str(part).lower() for part in runner.get('command', [])]
    profile = runner.get('profile')
    inferred = 'unspecified'
    if any('unicorn' in part or 'qemu' in part for part in runner_command):
        inferred = 'emulator'
    elif any(Path(part).stem == 'adb' for part in runner_command):
        inferred = 'device'
    if profile in ('device', 'emulator'):
        check(inferred in (profile, 'unspecified'), 6, 'runner_profile_disagrees_with_command',
              declared=profile, observed=inferred)
    else:
        profile = inferred
    check(required_runner is None or profile == required_runner, 6, 'required_runner_profile_missing',
          required=required_runner, actual=profile)

    before, after = checks.get('before_cleanup', {}), checks.get('after_cleanup', {})
    for key in sorted(targets.keys() & QUALITY_LIMITS):
        name = key[4:]
        value = after.get(name)
        check(type(value) is int, 6, 'quality_metric_not_measured', metric=name)
        if type(value) is int:
            check(value <= targets[key], 5, 'quality_limit_exceeded', metric=name, actual=value, limit=targets[key])
    savings = {key: before[key]-after[key] for key in METRICS
               if type(before.get(key)) is int and type(after.get(key)) is int}
    quality = {'function': function, 'original_sha256': binary_id, 'patched_sha256': verified['patched_sha256'],
               'real_patches': checks.get('patch_count'), 'cleanup_patches': len(cleanup_entries),
               'reachable_dispatcher_blocks': checks.get('reachable_dispatcher_blocks'),
               'before_cleanup': before, 'after_cleanup': after, 'cleanup_savings': savings,
               'rollback_ok': verified['rollback_ok'],
               'cleanup_unresolved_counts': dict(Counter(row['reason'] for row in cleanup.get('unresolved', []))),
               'runner_profile': profile, 'behavior_status': behavior.get('status'),
               'behavior_case_count': len(cases), 'behavior_matched_count': len(matched)}
    if fields:
        measured = [field for field in fields if observable_cases and len(observable_cases) == len(cases)
                    and all(case['fields'][field]['status'] != 'unknown' for case in observable_cases)]
        quality['observables'] = {'configured_fields': fields, 'measured_fields': measured,
                                  'case_status_counts': dict(Counter(case['status'] for case in observable_cases))}
    path_report = out/'v2_path_check.json'
    if path_report.is_file():
        try:
            path_data = read_json(path_report)
            check(path_data.get('original_sha256') == binary_id
                  and path_data.get('patched_sha256') == verified['patched_sha256']
                  and path_data.get('function', function) == function
                  and path_data.get('plan_hash', hashes['patch_plan']) == hashes['patch_plan'],
                  6, 'supplemental_path_check_identity_mismatch')
            path_cases = path_data.get('cases')
            check(path_data.get('status') == 'passed' and isinstance(path_cases, list)
                  and bool(path_cases) and all(isinstance(case, dict) and case.get('match') is True for case in path_cases),
                  6, 'supplemental_path_check_incomplete')
            method = path_data.get('method')
            if targets.get('require_path_check'):
                check(method in PATH_CHECK_METHODS, 6, 'supplemental_path_check_method_unknown')
            check(required_method is None or method == required_method, 6,
                  'supplemental_path_check_method_mismatch', required=required_method, actual=method)
            if method == 'unicorn_fixture_origin_sequence' and isinstance(path_cases, list):
                check(all(isinstance(case, dict)
                          and isinstance(case.get('original_path_sha256'), str)
                          and len(case['original_path_sha256']) == 64
                          and case['original_path_sha256'] == case.get('patched_path_sha256')
                          and type(case.get('original_visits')) is int and case['original_visits'] > 0
                          and case['original_visits'] == case.get('patched_visits')
                          and type(case.get('original_result')) is int
                          and case['original_result'] == case.get('patched_result')
                          and case.get('first_difference') is None
                          for case in path_cases), 6, 'supplemental_path_check_difference')
            if method == 'unicorn_memory_access_sequence':
                check(path_data.get('function') == function and path_data.get('plan_hash') == hashes['patch_plan'],
                      6, 'supplemental_path_check_binding_missing')
                check(path_data.get('profile') == 'emulator', 6, 'supplemental_path_check_profile_mismatch')
                if isinstance(path_cases, list):
                    matching = [case for case in path_cases if memory_case_matches(case) and case.get('match') is True]
                    check(len(matching) == len(path_cases), 6, 'supplemental_path_check_difference')
                    supported = {case['input'] for case in matching}
                    check(len({value & 0xffffffff for value in supported}) == len(matching),
                          6, 'supplemental_path_check_duplicate_inputs')
                    missing = [value for value in required_inputs if value not in supported]
                    check(not missing, 6, 'supplemental_path_check_inputs_missing', inputs=missing)
            path_profile = 'emulator' if method in PATH_CHECK_METHODS else 'unspecified'
            hashes['v2_path_check'] = digest(path_data)
            quality['supplemental_path_check'] = {
                'status': path_data.get('status'), 'method': method,
                'profile': path_data.get('profile', path_profile),
                'case_count': len(path_cases) if isinstance(path_cases, list) else 0,
                'sample': path_cases[:4] if isinstance(path_cases, list) else []}
        except (ValueError, OSError) as exc:
            check(False, 6, 'supplemental_path_check_invalid', detail=str(exc))
    elif targets.get('require_path_check') or required_method is not None:
        check(False, 6, 'supplemental_path_check_missing')
    report['quality'] = quality
    if issues:
        return report, None

    evidence = {'quality:summary': quality}
    evidence.update({'artifact:'+name: hashes[name] for name in hashes})
    evidence.update({'cleanup:unresolved_summary': quality['cleanup_unresolved_counts'],
                     'behavior:summary': {'profile': profile, 'cases': len(cases), 'matches': len(matched)}})
    for index, case in enumerate(matched[:12]):
        output = case['original']['return_value']
        sample = {'input': case.get('input'), 'output': output}
        if fields:
            sample = {'input': case.get('input'), 'runner_result': output,
                      'observables': {field: case['observable_comparison']['fields'][field]['original']
                                      for field in fields}}
        evidence['behavior:case:%d' % index] = sample
    for rule in rules_for_review:
        evidence['rule:' + rule['rule_id']] = rule
        for regression in rule['regressions']:
            evidence[regression['evidence_ref']] = regression
    candidate = digest({'binary_id': binary_id, 'artifact_hashes': hashes,
                        'patched_sha256': verified['patched_sha256'], 'quality_targets': targets})
    report['candidate_id'] = candidate
    return report, {'schema_version': 1, 'task': 'final_quality_review', 'candidate_id': candidate,
                    'binary_id': binary_id, 'evidence': evidence, 'evidence_refs': list(evidence),
                    'temporary_rules': rules_for_review, 'quality_targets': targets}


def feedback_request(issue, decision, binary_id):
    refs = decision['evidence_refs']
    evidence = issue.get('evidence', {})
    if (not isinstance(evidence, dict) or not set(refs) <= set(evidence)
            or len(refs) != len(set(refs)) or len(refs) > 48):
        raise ValueError('diagnostics require up to 48 unique, supplied evidence references')
    probe_sites = issue.get('available_probe_sites', [])
    excluded = issue.get('excluded_rules', [])
    if (not isinstance(probe_sites, list) or len(probe_sites) > 32
            or any(not isinstance(site, str) or 'insn:'+site not in refs for site in probe_sites)):
        raise ValueError('available probe sites must cite supplied instructions')
    if not isinstance(excluded, list) or any(value not in DEFAULT_RULES for value in excluded):
        raise ValueError('excluded_rules must name registered rules')
    return {'schema_version': 1, 'stage': decision['stage'], 'binary_id': binary_id,
            'reason_code': decision['root_cause'], 'evidence_version': issue['evidence_version'],
            'evidence_refs': sorted(refs), 'sources': sorted(set(decision['sources'])),
            'evidence': {key: evidence[key] for key in refs},
            'tried_actions': sorted(set(decision['tried_actions'])),
            'available_rule_ids': sorted(set(DEFAULT_RULES)-set(excluded)),
            'available_probe_sites': sorted(set(probe_sites))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default=str(HERE/'config/default.toml'))
    modes = parser.add_subparsers(dest='command', required=True)
    for kind, calls, tokens in (('feedback', 3, 120000), ('final', 1, 80000)):
        sub = modes.add_parser(kind)
        sub.add_argument('--output', type=Path, required=True)
        model = sub.add_mutually_exclusive_group()
        model.add_argument('--use-model', action='store_true')
        model.add_argument('--saved', type=Path)
        sub.add_argument('--model-timeout', type=int, default=120)
        sub.add_argument('--max-model-calls', type=int, default=calls)
        sub.add_argument('--model-token-limit', type=int, default=20000)
        sub.add_argument('--model-output-reserve', type=int, default=2048)
        sub.add_argument('--max-model-tokens', type=int, default=tokens)
        sub.add_argument('--model-provider-overhead-reserve', type=int, default=24000)
        if kind == 'feedback':
            sub.add_argument('--issue', type=Path, required=True)
        else:
            sub.add_argument('--patched-binary', type=Path)
            sub.add_argument('--quality-targets', type=Path)
    args = parser.parse_args(argv)
    with Path(args.config).open('rb') as stream:
        config = tomli.load(stream)

    def run_model(request):
        return dispatch(args.output, args.command, request, config.get('model', {}),
                        args.use_model, args.saved, args.model_timeout, args.max_model_calls,
                        args.model_token_limit, args.model_output_reserve,
                        args.max_model_tokens, args.model_provider_overhead_reserve)

    if args.command == 'feedback':
        issue = read_json(args.issue)
        decision = decide_issue(issue)
        report = {'schema_version': 1, 'decision': decision, 'model': {'status': 'not_needed',
                                                                     'online_calls_this_run': 0}}
        if decision['action'] == 'diagnose':
            binary_id = read(args.output, 'binary_manifest')['binary_id']
            report['binary_id'] = binary_id
            report['model'] = run_model(feedback_request(issue, decision, binary_id))
        path = args.output/'v2_issue_feedback.json'
        write_report(path, report)
        print('%s %s' % (decision['action'], path))
        return 0 if decision['action'] not in ('pending', 'diagnose') or report['model']['status'] == 'proposed' else 2

    targets = read_json(args.quality_targets) if args.quality_targets else {}
    report, request = build_quality(args.output, args.patched_binary, targets)
    if request is None:
        report['status'] = 'pending_script'
        report['earliest_stage'] = min(issue['earliest_stage'] for issue in report['issues'])
        report['model'] = {'status': 'not_needed', 'online_calls_this_run': 0}
    else:
        model = run_model(request)
        report['model'] = model
        report['status'] = 'pending_review'
        if model['status'] == 'proposed':
            proposal = model['proposal']
            current_report, current_request = build_quality(args.output, args.patched_binary, targets)
            if current_request != request:
                report = current_report
                report.update(status='pending_script', model=model)
                if not report['issues']:
                    report['issues'].append({'earliest_stage': 7, 'reason_code': 'candidate_changed_during_review'})
                report['earliest_stage'] = min(row['earliest_stage'] for row in report['issues'])
            elif proposal['disposition'] == 'ready':
                report['status'] = 'deliverable'
            else:
                report['status'] = 'pending_script'
                report['earliest_stage'] = min(row['earliest_stage'] for row in proposal['findings'] if row['blocking'])
    path = args.output/'v2_quality_report.json'
    write_report(path, report)
    print('%s %s' % (report['status'], path))
    return 0 if report['status'] == 'deliverable' else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print('error: %s' % exc, file=sys.stderr)
        sys.exit(1)
