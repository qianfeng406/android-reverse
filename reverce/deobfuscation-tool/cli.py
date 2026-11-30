"""D0/D1 offline artifact exporter; Python 3.8+."""
import argparse
import hashlib
import json
import re
import sqlite3
import sys
import tomli
from static_export import export
from normalize_capture import normalize
from model_adapter import ReplayAdapter
from model_adapter import CodexExecAdapter
from discover import discover, to_dot, choose_model_rules, DEFAULT_RULES, D2_COMPOSITION_VERSION
from probe import REGISTER_STRATEGY, compile_plan, normalize_probe_capture, selected_structure_id
from probe import digest as artifact_digest
from infer import infer_rules
from rule_review import build_request as build_rule_review_request, ReplayRuleReviewAdapter, CodexRuleReviewAdapter
from plan_patch import plan_patches
from apply_verify import apply_plan, verify_behavior
from model_policy import classify_blocker
from model_diagnostics import build_diagnostic_request, CodexDiagnosticAdapter, ReplayDiagnosticAdapter
from validation import validate
from pathlib import Path

VERSION = 1

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write(out, name, binary_id, data):
    if not re.fullmatch(r'[0-9a-f]{64}', binary_id): raise ValueError('invalid binary_id')
    validate(name, data, binary_id)
    out.mkdir(parents=True, exist_ok=True)
    (out / (name + '.json')).write_text(json.dumps({'schema_version': VERSION, 'kind': name, 'binary_id': binary_id, 'data': data}, indent=2) + '\n', encoding='utf-8')

def read(out, name, binary_id=None):
    path = out / (name + '.json')
    if not path.is_file(): raise ValueError('missing artifact: ' + str(path))
    obj = json.loads(path.read_text(encoding='utf-8'))
    if obj.get('schema_version') != VERSION or obj.get('kind') != name: raise ValueError('artifact version or kind mismatch: ' + str(path))
    if not re.fullmatch(r'[0-9a-f]{64}', obj.get('binary_id', '')): raise ValueError('invalid binary_id: ' + str(path))
    if binary_id and obj['binary_id'] != binary_id: raise ValueError('binary mismatch: ' + str(path))
    if 'data' not in obj: raise ValueError('missing data: ' + str(path))
    data = obj['data']
    if not isinstance(data, dict): raise ValueError('invalid artifact data: ' + str(path))
    fields = {'binary_manifest':['sha256','filename'], 'instruction_table':['function','instructions','source_sha256'], 'static_cfg':['function','blocks','source_sha256'], 'raw_trace':['runs','missing_fields'], 'structure_candidates':['rules_enabled','observed_graph','candidates','selected_candidate','unresolved'], 'probe_plan':['candidate_hub','probes','unresolved'], 'compiled_probe_plan':['function','structure_id','plan_id','binary_id','sources','probes'], 'transition_observations':['function','structure_id','plan_id','capture_ids','capture_source','records','router_observations','unpaired_events','diagnostics'], 'transition_rules':['function','structure_id','plan_id','rules'], 'unresolved_rules':['function','structure_id','plan_id','unresolved'], 'rule_reviews':['rules_hash','reviews'], 'model_proposal':['request','proposal','adapter'], 'model_diagnostic_reviews':['reviews'], 'patch_plan':['function','binary_id','plan_id','strategy','input_hashes','entries','unresolved'], 'verification_report':['function','plan_hash','original_sha256','patched_sha256','static_checks','rollback_ok','behavior','status']}
    if name not in fields: raise ValueError('unsupported artifact kind: ' + name)
    if any(field not in data for field in fields[name]): raise ValueError('missing required fields: ' + str(path))
    if name == 'binary_manifest' and data['sha256'] != obj['binary_id']: raise ValueError('manifest hash mismatch')
    if name in ('instruction_table','static_cfg','raw_trace'):
        key = {'instruction_table':'instructions','static_cfg':'blocks','raw_trace':'runs'}[name]
        if not isinstance(data[key], list) or not data[key]: raise ValueError('empty or invalid ' + key)
    if name == 'raw_trace':
        seen = set()
        for run in data['runs']:
            if not isinstance(run, dict) or any(k not in run for k in ('run_id','thread_id','invocation_id','input','return_value','events')): raise ValueError('invalid run')
            identity = (run['run_id'],run['thread_id'],run['invocation_id'])
            if identity in seen: raise ValueError('duplicate invocation')
            seen.add(identity)
            if not isinstance(run['events'], list) or any(event.get('event_index') != i for i,event in enumerate(run['events'],1)): raise ValueError('invalid event sequence')
    validate(name, data, obj['binary_id'])
    return obj

def legacy(path, binary_id):
    runs = {}
    source = digest(path)
    for line_no, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        m = re.match(r'^RUN (\d+): input=(-?\d+)$', line)
        b = re.match(r'^RUN (\d+) BLOCK (\d+): \+0x([\da-fA-F]+)', line)
        e = re.match(r'^END (\d+): input=(-?\d+) result=(-?\d+)$', line)
        if m:
            run, value = map(int, m.groups())
            if run in runs: raise ValueError('duplicate run at line %d' % line_no)
            runs[run] = {'run_id': run, 'input': value, 'return_value': None, 'thread_id': None, 'invocation_id': None, 'events': [], 'evidence': ['sha256:%s:line:%d' % (source, line_no)]}
        elif b:
            run, ordinal = map(int, b.group(1, 2))
            if run not in runs or runs[run]['return_value'] is not None or ordinal != len(runs[run]['events']) + 1: raise ValueError('invalid block order at line %d' % line_no)
            runs[run]['events'].append({'event_index': ordinal, 'type': 'block', 'start': {'binary_id': binary_id, 'module_offset': '0x%x' % int(b.group(3), 16)}, 'end': None, 'evidence': ['sha256:%s:line:%d' % (source, line_no)]})
        elif e:
            run, value, result = map(int, e.groups())
            if run not in runs or runs[run]['input'] != value or runs[run]['return_value'] is not None: raise ValueError('invalid end at line %d' % line_no)
            runs[run]['return_value'] = result
            runs[run]['evidence'].append('sha256:%s:line:%d' % (source, line_no))
    if not runs or any(x['return_value'] is None for x in runs.values()): raise ValueError('no complete runs')
    return {'source_sha256': source, 'missing_fields': ['thread_id', 'invocation_id', 'block_end', 'call_events', 'ret_events', 'out_of_function_events'], 'runs': list(runs.values())}

def add_policy_args(parser, timeout=False):
    parser.add_argument('--model-policy', choices=('off','on_blocker'), default='off')
    parser.add_argument('--model-saved')
    if timeout: parser.add_argument('--model-timeout', type=int, default=120)

def review_blocker(stage, artifacts, out, binary_id, args, config):
    if args.model_policy != 'on_blocker': return
    try:
        return _review_blocker_impl(stage, artifacts, out, binary_id, args, config)
    except Exception as exc:
        print('model diagnostic unavailable: %s' % exc, file=sys.stderr)

def _review_blocker_impl(stage, artifacts, out, binary_id, args, config):
    blocker = classify_blocker(stage, artifacts)
    if blocker is None: return
    request = build_diagnostic_request(stage, blocker, binary_id, artifacts)
    identity = artifact_digest(request)
    path = out / 'model_diagnostic_reviews.json'
    previous = read(out, 'model_diagnostic_reviews', binary_id)['data']['reviews'] if path.is_file() else []
    if any(item['request_hash'] == identity and item['status'] == 'proposed' for item in previous): return
    previous = [item for item in previous if item['request_hash'] != identity]
    if args.model_timeout < 1: raise ValueError('--model-timeout must be positive')
    adapter = 'replay' if args.model_saved else 'codex_exec'
    item = {'request_hash':identity,'request':request,'adapter':adapter,
            'model':{'name':config['model'].get('name'),'reasoning_effort':config['model'].get('reasoning_effort')}
                    if adapter == 'codex_exec' else None}
    try:
        if args.model_saved:
            item['proposal'] = ReplayDiagnosticAdapter(args.model_saved).propose(request)
        else:
            if config['model'].get('provider') != 'codex_exec': raise ValueError('on_blocker requires model.provider=codex_exec')
            item['proposal'] = CodexDiagnosticAdapter(config['model'], Path(__file__).parent, args.model_timeout).propose(request)
        item['status'] = 'proposed'
    except (ValueError, OSError) as exc:
        item['status'], item['error'] = 'model_failed', str(exc)
    write(out, 'model_diagnostic_reviews', binary_id, {'reviews':previous + [item]})

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', default=str(Path(__file__).parent / 'config/default.toml'))
    sub = p.add_subparsers(dest='command', required=True)
    a = sub.add_parser('init'); a.add_argument('--binary', required=True); a.add_argument('--output', required=True)
    a = sub.add_parser('import-legacy'); a.add_argument('--binary', required=True); a.add_argument('--log', required=True); a.add_argument('--output', required=True)
    a = sub.add_parser('static'); a.add_argument('--binary', required=True); a.add_argument('--disasm', required=True); a.add_argument('--function', required=True); a.add_argument('--output', required=True)
    a.add_argument('--function-rva', help='start of a function in a zero-based ELF load image (decimal or hex)')
    a.add_argument('--function-size', help='size in bytes of the function starting at --function-rva (decimal or hex)')
    a = sub.add_parser('import-capture'); a.add_argument('--binary', required=True); a.add_argument('--module', required=True); a.add_argument('--capture', required=True); a.add_argument('--output', required=True); a.add_argument('--merge', action='store_true')
    a = sub.add_parser('replay'); a.add_argument('--request', required=True); a.add_argument('--saved', required=True); a.add_argument('--output', required=True)
    a = sub.add_parser('discover'); a.add_argument('--output', required=True); a.add_argument('--rules', default=','.join(DEFAULT_RULES)); a.add_argument('--strategy', help='D2 recipe selector (default: all compatible recipes)'); a.add_argument('--use-model', action='store_true'); a.add_argument('--model-timeout', type=int, default=120); add_policy_args(a)
    a.add_argument('--trace-index'); a.add_argument('--module', help='module identity used when indexing the capture')
    a.add_argument('--trace-version', type=int, help='read the sealed graph at this version')
    a = sub.add_parser('plan-probes'); a.add_argument('--output', required=True); add_policy_args(a, timeout=True)
    a = sub.add_parser('import-probes'); a.add_argument('--capture', required=True); a.add_argument('--output', required=True)
    a = sub.add_parser('infer'); a.add_argument('--output', required=True); add_policy_args(a, timeout=True)
    a = sub.add_parser('review-rules'); a.add_argument('--output', required=True); a.add_argument('--source', required=True); a.add_argument('--use-model', action='store_true'); a.add_argument('--saved'); a.add_argument('--model-timeout', type=int, default=120)
    a = sub.add_parser('plan-patch'); a.add_argument('--binary', required=True); a.add_argument('--output', required=True); add_policy_args(a, timeout=True)
    a = sub.add_parser('verify-patch'); a.add_argument('--binary', required=True); a.add_argument('--patched-binary', required=True); a.add_argument('--runner-spec'); a.add_argument('--output', required=True); add_policy_args(a, timeout=True)
    a = sub.add_parser('stage'); a.add_argument('--output', required=True); a.add_argument('--from-stage', type=int, required=True)
    a = sub.add_parser('check'); a.add_argument('--output', required=True); a.add_argument('--artifact', required=True)
    args = p.parse_args(); out = Path(args.output)
    if getattr(args,'model_saved',None) and args.model_policy != 'on_blocker':
        raise ValueError('--model-saved requires --model-policy on_blocker')
    if getattr(args,'model_policy',None) == 'on_blocker' and args.model_timeout < 1:
        raise ValueError('--model-timeout must be positive')
    if args.command == 'discover' and args.use_model and args.model_policy == 'on_blocker':
        raise ValueError('choose either --use-model or --model-policy on_blocker')
    with open(args.config, 'rb') as f: config = tomli.load(f)
    if not isinstance(config.get('model'), dict): raise ValueError('config requires [model]')
    if args.command == 'init':
        bid = digest(args.binary); write(out, 'binary_manifest', bid, {'sha256': bid, 'filename': Path(args.binary).name})
    elif args.command == 'import-legacy':
        bid = digest(args.binary); read(out, 'binary_manifest', bid); write(out, 'raw_trace', bid, legacy(args.log, bid))
    elif args.command == 'static':
        bid = digest(args.binary); read(out, 'binary_manifest', bid)
        instructions, cfg = export(args.disasm, bid, args.function, args.binary, args.function_rva, args.function_size)
        if 'source_sha256' not in instructions:
            instructions['source_sha256'] = cfg['source_sha256'] = digest(args.disasm)
        write(out, 'instruction_table', bid, instructions); write(out, 'static_cfg', bid, cfg)
    elif args.command == 'import-capture':
        bid = digest(args.binary); read(out, 'binary_manifest', bid)
        data = normalize(args.capture, bid, args.module)
        if args.merge:
            previous = read(out, 'raw_trace', bid)['data']
            keys = {(r['run_id'],r['thread_id'],r['invocation_id']) for r in previous['runs']}
            run_ids = {r['run_id'] for r in previous['runs']}
            if any(r['run_id'] in run_ids for r in data['runs']): raise ValueError('duplicate run_id during merge')
            data['source_sha256s'] = sorted(set(previous.get('source_sha256s', []) + ([previous['source_sha256']] if 'source_sha256' in previous else []) + [data['source_sha256']]))
            data['runs'] = previous['runs'] + data['runs']
            data['missing_fields'] = sorted(set(previous['missing_fields'] + data['missing_fields']))
        write(out, 'raw_trace', bid, data)
    elif args.command == 'replay':
        request = json.loads(Path(args.request).read_text(encoding='utf-8')); proposal = ReplayAdapter(args.saved).propose(request)
        write(out, 'model_proposal', request['binary_id'], {'request':request, 'proposal':proposal, 'adapter':'replay'})
    elif args.command == 'discover':
        manifest = read(out, 'binary_manifest'); bid = manifest['binary_id']
        instruction = read(out, 'instruction_table', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        if args.trace_index:
            from index_trace import d2_summary
            summary = d2_summary(args.trace_index, args.module or manifest['data']['filename'], cfg['blocks'], bid,
                                 version=args.trace_version)
            if not summary['run_count']:
                raise ValueError('D1 index contains no complete invocation')
            trace = {'indexed_summary': summary}
        elif args.trace_version is not None:
            raise ValueError('--trace-version requires --trace-index')
        else:
            trace = read(out, 'raw_trace', bid)['data']
        rules = tuple(x.strip() for x in args.rules.split(',') if x.strip())
        if instruction['function'] != cfg['function'] or instruction['source_sha256'] != cfg['source_sha256']:
            raise ValueError('static instruction/CFG source mismatch')
        structure, plan = discover(instruction, cfg, trace, rules, bid, args.strategy)
        if args.use_model:
            if config['model'].get('provider') != 'codex_exec':
                raise ValueError('--use-model requires model.provider=codex_exec')
            if args.model_timeout < 1:
                raise ValueError('--model-timeout must be positive')
            blocks = cfg['blocks']; selected = structure['candidates'][:3]
            focus = set()
            for candidate in selected:
                focus.add(candidate['hub'])
                focus.update(candidate['comparison_blocks'][:3])
                focus.update(candidate['state_writers'][:2])
            spans = [(int(b['start'],16),int(b['end_exclusive'],16)) for b in blocks if b['start'] in focus]
            slices = [{'address':i['module_offset'],'mnemonic':i['mnemonic'],'operands':i['operands']}
                      for i in instruction['instructions'] if any(a <= int(i['module_offset'],16) < z for a,z in spans)][:48]
            refs = sorted({ref for x in selected for ref in x['evidence']} | {'insn:'+i['address'] for i in slices})
            summaries = [{'hub':x['hub'], **({'state_slot':x['state_slot']} if 'state_slot' in x
                                          else {'state_carrier':x['state_carrier']}), 'fan_in':x['fan_in'],
                          'observed_visits':x['observed_visits'], 'comparison_blocks':x['comparison_blocks'][:5],
                          'state_writers':x['state_writers'][:5], 'counterexamples':x['counterexamples']}
                         for x in selected]
            request = {'schema_version':1, 'task':'structure_hypothesis', 'binary_id':bid,
                       'scope':{'start':blocks[0]['start'], 'end_exclusive':blocks[-1]['end_exclusive']},
                       'evidence_refs':refs,
                       'facts':{'candidates':summaries, 'instruction_slice':slices, 'rules_enabled':list(rules)}}
            proposal = CodexExecAdapter(config['model'], Path(__file__).parent, timeout=args.model_timeout).propose(request)
            rules, requested = choose_model_rules(proposal, rules)
            if requested:
                structure, plan = discover(instruction, cfg, trace, rules, bid, args.strategy)
                structure['model_rule_selection'] = requested
            write(out, 'model_proposal', bid, {'request':request,'proposal':proposal,'adapter':'codex_exec'})
        structure['d2_input_identity'] = artifact_digest({
            'engine': D2_COMPOSITION_VERSION, 'strategy': args.strategy, 'rules': rules,
            'static': artifact_digest([instruction, cfg]), 'trace': artifact_digest(trace),
        })
        write(out, 'structure_candidates', bid, structure)
        write(out, 'probe_plan', bid, plan)
        (out / 'observed_graph.dot').write_text(to_dot(structure), encoding='utf-8')
        review_blocker(2, {'instruction_table':instruction,'static_cfg':cfg,'raw_trace':trace,
                           'structure_candidates':structure,'probe_plan':plan}, out, bid, args, config)
    elif args.command == 'plan-probes':
        bid = read(out, 'binary_manifest')['binary_id']
        instruction = read(out, 'instruction_table', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        structure = read(out, 'structure_candidates', bid)['data']
        probes = read(out, 'probe_plan', bid)['data']
        try:
            plan = compile_plan(instruction, cfg, structure, probes, bid)
        except ValueError as exc:
            if str(exc).startswith(('unsupported D2 state location:', 'D3 found no supported state writes:')):
                review_blocker(3, {'instruction_table':instruction,'static_cfg':cfg,
                                   'structure_candidates':structure,'probe_plan':probes,
                                   'compiled_probe_plan':{'unsupported':[{'reason':str(exc)}]}}, out, bid, args, config)
            raise
        write(out, 'compiled_probe_plan', bid, plan)
        review_blocker(3, {'instruction_table':instruction,'static_cfg':cfg,'structure_candidates':structure,
                           'probe_plan':probes,'compiled_probe_plan':plan}, out, bid, args, config)
    elif args.command == 'import-probes':
        bid = read(out, 'binary_manifest')['binary_id']
        plan = read(out, 'compiled_probe_plan', bid)['data']
        structure = read(out, 'structure_candidates', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        observations = normalize_probe_capture(args.capture, bid, plan, structure, cfg)
        if not observations['records']:
            from v2_quality import write_report
            write_report(out/'probe_capture_gap.json', {
                'binary_id':bid, 'plan_id':plan['plan_id'], 'sha256':observations['capture_source']['sha256'],
                'calls':len(observations['capture_ids']), 'diagnostics':observations['diagnostics'][:8]})
        write(out, 'transition_observations', bid, observations)
    elif args.command == 'infer':
        bid = read(out, 'binary_manifest')['binary_id']
        instruction = read(out, 'instruction_table', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        structure = read(out, 'structure_candidates', bid)['data']
        observations = read(out, 'transition_observations', bid)['data']
        plan = read(out, 'compiled_probe_plan', bid)['data']
        if (observations['plan_id'] != plan['plan_id'] or observations['structure_id'] != plan['structure_id']
                or observations.get('strategy','stack_slot_v1') != plan.get('strategy','stack_slot_v1')):
            raise ValueError('D3 observation/plan mismatch')
        if plan['structure_id'] != selected_structure_id(structure, bid):
            raise ValueError('D3 plan/current D2 structure mismatch')
        if plan.get('strategy') == REGISTER_STRATEGY and plan['cfg_id'] != artifact_digest(cfg):
            raise ValueError('D3 register plan/CFG mismatch')
        rules, unresolved = infer_rules(instruction, cfg, structure, observations, bid)
        write(out, 'transition_rules', bid, rules)
        write(out, 'unresolved_rules', bid, unresolved)
        review_blocker(4, {'instruction_table':instruction,'static_cfg':cfg,'structure_candidates':structure,
                           'transition_observations':observations,'transition_rules':rules,
                           'unresolved_rules':unresolved}, out, bid, args, config)
    elif args.command == 'review-rules':
        bid = read(out, 'binary_manifest')['binary_id']
        rules = read(out, 'transition_rules', bid)['data']
        observations = read(out, 'transition_observations', bid)['data']
        instructions = read(out, 'instruction_table', bid)['data']
        source = next((x for x in rules['rules'] if x['source_block'] == args.source), None)
        if source is None: raise ValueError('unknown D4 rule source: ' + args.source)
        if args.use_model == bool(args.saved): raise ValueError('choose exactly one of --use-model or --saved')
        request = build_rule_review_request(source, instructions, observations, bid)
        if args.use_model:
            if config['model'].get('provider') != 'codex_exec' or args.model_timeout < 1:
                raise ValueError('review requires codex_exec and positive --model-timeout')
            proposal = CodexRuleReviewAdapter(config['model'], Path(__file__).parent, args.model_timeout).propose(request)
            adapter = 'codex_exec'
        else:
            proposal = ReplayRuleReviewAdapter(args.saved).propose(request)
            adapter = 'replay'
        identity = artifact_digest(rules)
        previous = read(out, 'rule_reviews', bid)['data'] if (out/'rule_reviews.json').is_file() else None
        reviews = [x for x in previous['reviews'] if x['request']['source_block'] != args.source] if previous and previous['rules_hash'] == identity else []
        reviews.append({'request':request,'proposal':proposal,'adapter':adapter})
        write(out, 'rule_reviews', bid, {'rules_hash':identity,'reviews':sorted(reviews,key=lambda x:int(x['request']['source_block'],16))})
    elif args.command == 'plan-patch':
        bid = digest(args.binary); read(out, 'binary_manifest', bid)
        instruction = read(out, 'instruction_table', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        structure = read(out, 'structure_candidates', bid)['data']
        rules = read(out, 'transition_rules', bid)['data']
        unresolved = read(out, 'unresolved_rules', bid)['data']
        current = {name:artifact_digest(read(out, name, bid)['data']) for name in
                   ('instruction_table','static_cfg','structure_candidates','transition_observations')}
        if rules.get('input_hashes') != current or unresolved.get('input_hashes') != current:
            raise ValueError('D4 inputs changed since inference')
        if any(rules[k] != unresolved[k] for k in ('plan_id','structure_id','function')):
            raise ValueError('D4 rules/unresolved mismatch')
        plan = plan_patches(args.binary, instruction, cfg, structure, rules, unresolved, bid)
        write(out, 'patch_plan', bid, plan)
        review_blocker(5, {'instruction_table':instruction,'static_cfg':cfg,'structure_candidates':structure,
                           'transition_rules':rules,'unresolved_rules':unresolved,'patch_plan':plan}, out, bid, args, config)
    elif args.command == 'verify-patch':
        bid = digest(args.binary); read(out, 'binary_manifest', bid)
        plan = read(out, 'patch_plan', bid)['data']
        instruction = read(out, 'instruction_table', bid)['data']
        cfg = read(out, 'static_cfg', bid)['data']
        structure = read(out, 'structure_candidates', bid)['data']
        rules = read(out, 'transition_rules', bid)['data']
        if plan['input_hashes'].get('transition_rules') != artifact_digest(rules):
            raise ValueError('D5 transition rules changed')
        result = apply_plan(args.binary, plan, args.patched_binary, instruction, cfg, structure)
        spec = json.loads(Path(args.runner_spec).read_text(encoding='utf-8')) if args.runner_spec else None
        behavior = verify_behavior(spec, args.binary, args.patched_binary)
        static_passed = result['rollback_ok'] and result['static_checks']['reachable_dispatcher_blocks'] == 0
        status = ('failed' if not static_passed or behavior['status'] == 'failed' else
                  'passed' if behavior['status'] == 'passed' else 'not_run')
        report = {'function':plan['function'],'plan_hash':artifact_digest(plan),
                  'original_sha256':result['original_sha256'],'patched_sha256':result['patched_sha256'],
                  'patched_binary_path':result['repaired_binary_path'],'static_checks':result['static_checks'],
                  'rollback_ok':result['rollback_ok'],'behavior':behavior,'status':status,
                  'patched_instruction_table':result['patched_instruction_table'],
                  'patched_cfg':result['patched_cfg'],'reachable_graph':result['reachable_graph'],'display_graph':result['display_graph']}
        write(out, 'verification_report', bid, report)
        review_blocker(6, {'instruction_table':instruction,'static_cfg':cfg,'structure_candidates':structure,
                           'patch_plan':plan,'verification_report':report}, out, bid, args, config)
    elif args.command == 'stage':
        if args.from_stage not in range(0, 8): raise ValueError('stage must be 0 through 7')
        if args.from_stage == 7:
            from v2_quality import build_quality, read_json
            from v2_review import validate_final
            final = read_json(out/'v2_quality_report.json')
            targets = read_json(out/'quality_targets.json') if (out/'quality_targets.json').is_file() else final['quality_targets']
            current, request = build_quality(out, None, targets)
            model = final.get('model',{})
            if (not request or final.get('status') != 'deliverable'
                    or current['candidate_id'] != final.get('candidate_id')
                    or model.get('status') != 'proposed' or model.get('request') != request):
                raise ValueError('D7 review missing or no longer matches current evidence')
            validate_final(request,model['proposal'])
            if model['proposal']['disposition'] != 'ready':
                raise ValueError('D7 review requires more work')
            print('stage 7 inputs validated')
            return
        required = {0:['binary_manifest'], 1:['binary_manifest','instruction_table','static_cfg','raw_trace'], 2:['structure_candidates','probe_plan'], 3:['compiled_probe_plan','transition_observations'], 4:['transition_rules','unresolved_rules'], 5:['patch_plan'], 6:['verification_report']}
        manifest = read(out, 'binary_manifest'); bid = manifest['binary_id']
        names = required[args.from_stage]
        if args.from_stage == 1 and (out/'indexed_trace.json').is_file():
            from index_trace import d2_summary, verify_receipt
            handoff = json.loads((out/'indexed_trace.json').read_text(encoding='utf-8'))
            if handoff.get('binary_id') != bid:
                raise ValueError('D1 snapshot binary mismatch')
            verify_receipt(out/'trace.sqlite',handoff)
            blocks = read(out, 'static_cfg', bid)['data']['blocks']
            snap = d2_summary(out/'trace.sqlite', handoff['module'], blocks, bid, version=handoff['version'])
            if not snap['run_count'] or artifact_digest(snap) != handoff['summary_sha256']:
                raise ValueError('D1 snapshot incomplete or changed')
            names = [name for name in names if name != 'raw_trace']
        artifacts = {name:read(out, name, bid) for name in names}
        if args.from_stage == 2:
            if artifacts['structure_candidates']['data']['selected_candidate'] != artifacts['probe_plan']['data']['candidate_hub']:
                raise ValueError('D2 candidate/probe plan mismatch')
        if args.from_stage == 3:
            plan = artifacts['compiled_probe_plan']['data']
            observed = artifacts['transition_observations']['data']
            if any(plan[k] != observed[k] for k in ('plan_id', 'structure_id', 'function')):
                raise ValueError('D3 plan/observation mismatch')
            if plan.get('strategy','stack_slot_v1') != observed.get('strategy','stack_slot_v1'):
                raise ValueError('D3 strategy mismatch')
            structure = read(out, 'structure_candidates', bid)['data']
            if plan['structure_id'] != selected_structure_id(structure, bid):
                raise ValueError('D3 plan/current D2 structure mismatch')
            if plan.get('strategy') == REGISTER_STRATEGY:
                cfg = read(out, 'static_cfg', bid)['data']
                if plan['cfg_id'] != artifact_digest(cfg):
                    raise ValueError('D3 register plan/CFG mismatch')
                replayed = normalize_probe_capture(observed['capture_source']['path'], bid, plan, structure, cfg)
                if replayed != observed:
                    raise ValueError('D3 register observations differ from the recorded capture')
        if args.from_stage == 4:
            rules = artifacts['transition_rules']['data']
            unresolved = artifacts['unresolved_rules']['data']
            if any(rules[k] != unresolved[k] for k in ('plan_id', 'structure_id', 'function')):
                raise ValueError('D4 rules/unresolved mismatch')
            observed = read(out, 'transition_observations', bid)['data']
            if any(rules[k] != observed[k] for k in ('plan_id', 'structure_id', 'function')):
                raise ValueError('D4 rules/observations mismatch')
            if rules.get('strategy','stack_slot_v1') != observed.get('strategy','stack_slot_v1'):
                raise ValueError('D4 strategy mismatch')
            if rules.get('input_hashes') != unresolved.get('input_hashes'):
                raise ValueError('D4 rules/unresolved input mismatch')
            if rules.get('input_hashes'):
                current = {name:artifact_digest(read(out, name, bid)['data']) for name in
                           ('instruction_table','static_cfg','structure_candidates','transition_observations')}
                if rules['input_hashes'] != current:
                    raise ValueError('D4 inputs changed since inference')
        if args.from_stage == 5:
            plan = artifacts['patch_plan']['data']
            rules = read(out, 'transition_rules', bid)['data']
            current = {name:artifact_digest(read(out, name, bid)['data']) for name in
                       ('instruction_table','static_cfg','structure_candidates','transition_rules')}
            if plan['input_hashes'] != current or plan['plan_id'] != rules['plan_id']:
                raise ValueError('D5 inputs changed since planning')
        if args.from_stage == 6:
            report = artifacts['verification_report']['data']
            plan = read(out, 'patch_plan', bid)['data']
            current = {name:artifact_digest(read(out, name, bid)['data']) for name in
                       ('instruction_table','static_cfg','structure_candidates','transition_rules')}
            if plan['input_hashes'] != current:
                raise ValueError('D5 inputs changed since planning')
            if report['plan_hash'] != artifact_digest(plan) or report['status'] != 'passed':
                raise ValueError('D6 verification incomplete or plan changed')
            if digest(report['patched_binary_path']) != report['patched_sha256']:
                raise ValueError('D6 patched binary changed or missing')
        print('stage %d inputs validated' % args.from_stage)
    else:
        print(json.dumps(read(out, args.artifact), indent=2))

if __name__ == '__main__':
    try: main()
    except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print('error: %s' % exc, file=sys.stderr); sys.exit(1)
