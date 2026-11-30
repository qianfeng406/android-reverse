"""Run or resume one immutable D0–D7 analysis attempt from a JSON experiment specification."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid

from cli import read
from discover import CORE_RULES, DEFAULT_RULES, D2_COMPOSITION_VERSION
from infer import InferenceCapabilityGap, inference_capability_gap
from index_trace import d2_summary, graph, ingest, verify_receipt
from probe import REGISTER_STRATEGY, digest, probe_capability_gap
from static_export import function_extent
from v2_quality import file_hash, read_json, write_report

ROOT = Path(__file__).resolve().parent
REGISTER_NORMALIZATION_VERSION = 2
REGISTER_INFERENCE_VERSION = 1


class Pending(Exception):
    """The next action needs new evidence, capabilities, or a successful review."""


@contextmanager
def attempt_lock(out):
    out.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(out/'attempt.lock.sqlite'), timeout=1)
    try:
        db.execute('BEGIN EXCLUSIVE')
        yield
    finally:
        db.close()


def execute(command, allowed=(0,)):
    proc = subprocess.run(list(map(str, command)), capture_output=True, text=True, errors='replace')
    if proc.returncode not in allowed:
        raise ValueError((proc.stderr.strip() or proc.stdout.strip() or 'command failed')[-1200:])
    return proc.stdout.strip()


def source_stamp(path):
    info = Path(path).stat()
    return [info.st_size, info.st_mtime_ns]


def fixture(spec_path, setting, phase, capture, plan=None):
    from fixture_capture import collect_fixture
    descriptor = (spec_path.resolve().parent/setting['fixture_capture']).resolve()
    settings = read_json(descriptor)
    expected = (descriptor.parent/settings['binary']).resolve()
    binary = (spec_path.resolve().parent/setting['binary']).resolve()
    if settings['fixture'] != setting['function'] or file_hash(expected) != file_hash(binary):
        raise ValueError('fixture descriptor does not match the analysis binary and function')
    capture.parent.mkdir(parents=True,exist_ok=True)
    return collect_fixture(descriptor,phase,capture,phase+'-'+uuid.uuid4().hex[:16],plan_path=plan)


class Attempt:
    def __init__(self, args):
        self.args = args
        self.out = args.output.resolve()
        spec = read_json(args.spec)
        if getattr(args, 'd2_strategy', None):
            spec['d2_strategy'] = args.d2_strategy
        for key in ('binary', 'disasm', 'd1', 'runner_spec'):
            spec[key] = str((args.spec.resolve().parent/spec[key]).resolve())
        if not spec.get('module') or not spec.get('function'):
            raise ValueError('spec requires module and function')
        if 'function_rva' in spec or 'function_size' in spec:
            extent = function_extent(spec.get('function_rva'), spec.get('function_size'))
            if extent is None:
                raise ValueError('function_rva and function_size must be supplied together as integers')
            start, end = extent
            spec['function_rva'] = hex(start)
            spec['function_size'] = end - start
        if 'buffer_path_check' in spec:
            from buffer_path_check import buffer_size
            buffer_size(spec['buffer_path_check'])
            if spec.get('fixture_path_check'):
                raise ValueError('fixture_path_check and buffer_path_check are mutually exclusive')
            if 'function_rva' not in spec:
                raise ValueError('buffer_path_check requires a static function RVA and size')
        self.spec = spec
        self.bid = file_hash(spec['binary'])
        self.plan = self.out/'compiled_probe_plan.json'
        self.patched = self.out/'repaired.so'
        self.db = self.out/'trace.sqlite'
        self.config = args.config.resolve()
        # A new target, collector input or verification contract gets a new output directory.
        contract = {'spec':spec, 'binary':self.bid, 'disasm':file_hash(spec['disasm']),
                    'runner':file_hash(spec['runner_spec']), 'config':file_hash(self.config)}
        if spec.get('fixture_capture'):
            contract['fixture'] = file_hash(args.spec.resolve().parent/spec['fixture_capture'])
        identity = digest(contract)
        self.path = self.out/'attempt.json'
        self.state = read_json(self.path) if self.path.exists() else {
            'schema_version':1, 'attempt_id':identity, 'binary_id':self.bid, 'spec':spec,
            'status':'new', 'stages':{}, 'events':[], 'rule_sets':[], 'artifacts':{}}
        if self.state['attempt_id'] != identity:
            # Upgrade the earlier manifest only after proving identical source bytes.
            if (not Path(spec['d1']).is_file() or self.state['attempt_id'] not in
                    (digest(dict(contract,d1_source=source_stamp(spec['d1']))),
                     digest(dict(contract,d1=file_hash(spec['d1']))))):
                raise ValueError('attempt contract changed; use a new output directory')
            self.state['attempt_id'] = identity
        self.stage = 0
        self.save()

    def save(self):
        write_report(self.path, self.state)

    def event(self, action, **details):
        self.state['events'].append(dict(stage=self.stage, action=action, **details))
        self.save()

    def cli(self, command, *params):
        execute([sys.executable, ROOT/'cli.py', '--config', self.config, command,
                 '--output', self.out, *params])

    def artifact(self, name):
        return read(self.out, name, self.bid)['data']

    def phase(self, stage, signature, files, fn):
        self.stage = stage
        key = str(stage)
        old = self.state['stages'].get(key)
        if old and old['signature'] == signature and all(
                (self.out/name).is_file() and file_hash(self.out/name) == sha
                for name, sha in old['outputs'].items()):
            return
        for later in list(self.state['stages']):
            if int(later) >= stage:
                previous = self.state['stages'].pop(later)
                for name in previous['outputs']:
                    self.state['artifacts'].pop(name,None)
        self.state['artifacts'].pop('v2_quality_report.json',None)
        self.state['status'] = 'running'
        self.event('start')
        start = time.monotonic()
        fn()
        hashes = {name:file_hash(self.out/name) for name in files}
        self.state['stages'][key] = {'signature':signature, 'outputs':hashes}
        self.state['artifacts'].update(hashes)
        self.event('passed', seconds=round(time.monotonic()-start,3))

    def v2(self, command, *params):
        flags = ['--use-model'] if self.args.use_model else []
        if command == 'final' and self.args.saved_review:
            flags = ['--saved', self.args.saved_review]
        execute([sys.executable, ROOT/'v2_quality.py', '--config', self.config, command,
                 '--output', self.out, '--model-timeout', self.args.model_timeout, *flags, *params], (0,2))

    def gate(self, stage):
        from v2_feedback_bridge import issue_for
        self.stage = stage
        issue = issue_for(self.out, stage)
        if not issue:
            return None
        return self.feedback(stage,issue)

    def feedback(self, stage, issue):
        name = 'issue-D%d-%s.json' % (stage, digest(issue)[:16])
        write_report(self.out/name, issue)
        self.v2('feedback','--issue',self.out/name)
        reply = read_json(self.out/'v2_issue_feedback.json')
        write_report(self.out/('feedback-'+name),reply)
        self.event('feedback', issue=name, result='feedback-'+name,
                   action_selected=reply['decision']['action'], model=reply['model']['status'])
        self.state['next_action'] = {'stage':reply['decision']['earliest_stage'],
                                    'action':reply['decision']['action'], 'reason_code':reply['decision']['reason_code'],
                                    'evidence':name,
                                    'proposal':reply['model'].get('proposal')}
        if 'capability_gap' in reply['decision']:
            self.state['next_action']['capability_gap'] = reply['decision']['capability_gap']
        self.save()
        return reply

    def collect_index(self):
        s = self.spec
        receipt = ingest(self.db,s['d1'],self.bid,s['module'],expected_sha256=s.get('d1_sha256'))
        if source_stamp(s['d1']) != self.stamp or s.get('d1_sha256',receipt['sha256']) != receipt['sha256']:
            raise ValueError('D1 source changed during ingestion or differs from its expected digest')
        snap = d2_summary(self.db,s['module'],self.artifact('static_cfg')['blocks'],self.bid,
                          version=receipt['version'])
        if not snap['run_count']:
            raise Pending('D1 needs a complete invocation; acquire a new capture and start a new attempt')
        handoff = {k:receipt[k] for k in ('binary_id','version','module','sha256','bytes','rows','complete','invocations')}
        handoff['summary_sha256'] = digest(snap)
        write_report(self.out/'indexed_trace.json',handoff)
        write_report(self.out/'graph_summary.json',graph(self.db,version=receipt['version'],
                        module=s['module'],binary_id=self.bid,limit=128))
        self.cli('stage','--from-stage',1)

    def prepare(self):
        s = self.spec
        def static():
            self.cli('init','--binary',s['binary'])
            extent = ('--function-rva', s['function_rva'], '--function-size', s['function_size']) if 'function_rva' in s else ()
            self.cli('static','--binary',s['binary'],'--disasm',s['disasm'],'--function',s['function'],*extent)
            self.cli('stage','--from-stage',0)
        self.phase(0,self.state['attempt_id'],['binary_manifest.json','static_cfg.json','instruction_table.json'],static)
        self.stage = 1
        archived = self.state.get('d1_source_stamp')
        if not Path(s['d1']).is_file() and not archived and self.args.collect_fixture:
            fixture(self.args.spec,s,'d1',Path(s['d1']))
            self.event('capture',capture=s['d1'])
        if Path(s['d1']).is_file():
            self.stamp = source_stamp(s['d1'])
            if archived and archived != self.stamp:
                raise ValueError('D1 source changed; use a new attempt directory')
            self.state['d1_source_stamp'] = self.stamp
        elif not archived or '1' not in self.state['stages']:
            raise Pending('D1 awaits a capture for the selected fixture')
        if not self.db.is_file() and '1' in self.state['stages']:
            del self.state['stages']['1']
        self.phase(1,self.state['attempt_id'],['indexed_trace.json','graph_summary.json'],self.collect_index)
        snap = read_json(self.out/'indexed_trace.json')
        verified = verify_receipt(self.db,snap,source=s['d1'],verify_sha256=self.args.verify_shard)
        if verified['restored']:
            self.event('restored_sealed_shard',sha256=snap['sha256'])
        self.cli('stage','--from-stage',1)
        rules = tuple(self.state['rule_sets'][-1] if self.state['rule_sets'] else s.get('rules',DEFAULT_RULES))
        strategy = s.get('d2_strategy')
        if 'd2_strategy' in s and (not isinstance(strategy, str) or not strategy):
            raise ValueError('d2_strategy must name a registered D2 recipe selector')
        strategy_args = ('--strategy', strategy) if strategy else ()
        while True:
            def discover():
                self.cli('discover','--trace-index',self.db,'--trace-version',snap['version'],
                         '--module',s['module'],'--rules',','.join(rules),*strategy_args)
                self.cli('stage','--from-stage',2)
            signature = digest([D2_COMPOSITION_VERSION, snap['summary_sha256'], strategy, rules])
            self.phase(2,signature,['structure_candidates.json','probe_plan.json'],discover)
            reply = self.gate(2)
            if not reply:
                break
            decision = reply['decision']
            proposal = reply['model'].get('proposal',{})
            if decision['action']=='use_registered_rule':
                suggested = DEFAULT_RULES
            elif (reply['model']['status'] == 'proposed'
                  and proposal['next_action'] == 'use_registered_rule' and proposal['rule_ids']):
                suggested = tuple(rule for rule in DEFAULT_RULES
                                  if rule in CORE_RULES or rule in proposal['rule_ids'])
            else:
                if reply['model']['status'] == 'proposed':
                    self.state['next_action'].update(action='pending', requested_action=proposal['next_action'],
                                                     reason_code='diagnostic_action_requires_implementation')
                    self.save()
                    raise Pending('D2 diagnostic awaits a registered check; see v2_issue_feedback.json')
                raise Pending('D2 requires '+decision['action']+'; see v2_issue_feedback.json')
            if tuple(suggested)==rules or list(suggested) in self.state['rule_sets'] or len(self.state['rule_sets'])>=3:
                raise Pending('D2 exhausted distinct registered rule combinations for this evidence')
            self.state['rule_sets'].append(list(suggested))
            self.save()
            rules = tuple(suggested)
        self.stage = 3
        gap = probe_capability_gap(self.artifact('structure_candidates'))
        if gap:
            self.gate(3)
            raise Pending('D3 needs a probe planner for the %s state carrier at %s'
                          % (gap['carrier']['kind'], gap['hub']))
        self.cli('plan-probes')

    def new_capture(self, ordinal):
        capture = self.out/('live-d3-%d.jsonl' % ordinal)
        if capture.is_file():
            raise ValueError('capture path already in use, inspect the interrupted attempt: '+str(capture))
        fixture(self.args.spec,self.spec,'d3',capture,self.plan)
        self.state['active_capture'] = str(capture)
        self.event('capture',ordinal=ordinal,capture=str(capture))
        return capture

    def retry_capture(self):
        action = self.state.get('next_action',{})
        if (not self.args.collect_fixture or self.stage not in (3,4)
                or action.get('action') != 'recollect'):
            return False
        revisions = self.state.setdefault('recollections',[])
        if len(revisions) >= self.args.max_recollections:
            return False
        revision = self.out/'history'/('observations-%d' % (len(revisions)+1))
        revision.mkdir(parents=True,exist_ok=True)
        for name in ('attempt.json','probe_capture_gap.json','transition_observations.json','transition_rules.json',
                     'unresolved_rules.json','v2_issue_feedback.json'):
            if (self.out/name).is_file():
                shutil.copy2(self.out/name,revision/name)
        self.args.d3 = self.new_capture(len(revisions)+1)
        revisions.append(str(revision))
        self.state.pop('d3_sha256',None)
        self.state.pop('next_action',None)
        self.save()
        return True

    def finish(self):
        s = self.spec
        plan = self.artifact('compiled_probe_plan')
        if self.args.collect_fixture:
            active = self.state.get('active_capture')
            if active:
                if self.args.d3 and self.args.d3.resolve() != Path(active).resolve():
                    raise ValueError('explicit D3 file differs from selected fixture capture')
                self.args.d3 = Path(active)
            elif not self.args.d3:
                self.args.d3 = self.new_capture(0)
        cached = self.state.get('d3_sha256')
        if not self.args.d3 and not cached:
            self.state['expected_plan_id'] = plan['plan_id']
            self.gate(3)
            raise Pending('D3 awaits a capture for plan '+plan['plan_id'])
        source_hash = file_hash(self.args.d3) if self.args.d3 else cached
        if self.state.get('d3_sha256',source_hash) != source_hash:
            raise ValueError('D3 capture changed; use a new attempt directory')
        def observations():
            if self.args.d3 is None:
                raise Pending('D3 normalized evidence changed; supply its matching capture to recover')
            try:
                self.cli('import-probes','--capture',self.args.d3)
            except ValueError:
                gapfile = self.out/'probe_capture_gap.json'
                gap = read_json(gapfile) if gapfile.is_file() else {}
                if (gap.get('binary_id'),gap.get('plan_id'),gap.get('sha256')) != (self.bid,plan['plan_id'],source_hash):
                    raise
                self.feedback(3,{'stage':3,'earliest_stage':3,'root_cause':'no_observed_source',
                    'quality':'missing_boundary' if gap['diagnostics'] else 'wrong_sample_phase',
                    'script_budget_remaining':1,'evidence_refs':['capture:summary'],
                    'evidence':{'capture:summary':gap},'evidence_version':digest(gap)})
                raise Pending('D3 needs a new capture containing a complete source occurrence')
            # Register import already replays the bounded capture against the current CFG.
            if plan.get('strategy') != REGISTER_STRATEGY:
                self.cli('stage','--from-stage',3)
            if self.artifact('transition_observations')['capture_source']['sha256'] != source_hash:
                raise ValueError('D3 evidence changed during normalization')
            self.state['d3_sha256'] = source_hash
        dependencies = [plan['plan_id'], source_hash]
        if plan.get('strategy') == REGISTER_STRATEGY:
            dependencies.append(REGISTER_NORMALIZATION_VERSION)
        self.phase(3,digest(dependencies),
                   ['compiled_probe_plan.json','transition_observations.json'],observations)
        self.check_issue(3)
        gap = inference_capability_gap(self.artifact('structure_candidates'), plan.get('strategy', 'stack_slot_v1'))
        if gap:
            self.gate(4)
            raise InferenceCapabilityGap(gap)
        rule_inputs = file_hash(self.out/'transition_observations.json')
        if plan.get('strategy') == REGISTER_STRATEGY:
            rule_inputs = digest([rule_inputs, REGISTER_INFERENCE_VERSION])
        self.phase(4,rule_inputs,
                   ['transition_rules.json','unresolved_rules.json'],lambda:self.cli('infer'))
        self.cli('stage','--from-stage',4)
        revisions = self.state.get('recollections',[])
        if revisions:
            old = Path(revisions[-1])
            if (old/'unresolved_rules.json').is_file():
                retest = {'attempt_id':old.name,'transition_observations':read(old,'transition_observations',self.bid)['data'],
                          'unresolved_rules':read(old,'unresolved_rules',self.bid)['data']}
                write_report(self.out/'v2_d4_retest.json',retest)
        self.check_issue(4)
        self.phase(5,file_hash(self.out/'transition_rules.json'),['patch_plan.json'],
                   lambda:self.cli('plan-patch','--binary',s['binary']))
        self.cli('stage','--from-stage',5)
        self.check_issue(5)
        outputs = ['verification_report.json','repaired.so','effective_runner.json','quality_targets.json']
        if s.get('fixture_path_check') or 'buffer_path_check' in s:
            outputs.append('v2_path_check.json')
        previous = self.state.get('next_action',{})
        if ('6' in self.state['stages'] and previous.get('stage') == 6
                and previous.get('action') in ('recover_runner','run_checks','refresh_inputs')):
            old_report = self.artifact('verification_report')
            write_report(self.out/'history'/('D6-'+digest(old_report)[:16]+'.json'),old_report)
            del self.state['stages']['6']
            self.state.pop('next_action',None)
            self.event('retry_verification',reason=previous['action'])
        self.phase(6,file_hash(self.out/'patch_plan.json'),outputs,self.verify)
        reply = self.gate(6)
        if reply and reply['decision']['action'] == 'retest':
            self.retest_behavior()
            reply = self.gate(6)
        if reply:
            raise Pending('D6 requires '+reply['decision']['action']+'; see v2_issue_feedback.json')
        self.cli('stage','--from-stage',6)
        self.stage = 7
        self.v2('final','--patched-binary',self.patched,'--quality-targets',self.out/'quality_targets.json')
        report = read_json(self.out/'v2_quality_report.json')
        history = self.out/'history'/('review-'+digest(report)[:20]+'.json')
        if not history.exists():
            write_report(history,report)
        self.event('final_review',status=report['status'],model=report['model']['status'],
                   online_calls=report['model']['online_calls_this_run'],report=str(history.relative_to(self.out)))
        self.state['artifacts']['v2_quality_report.json'] = file_hash(self.out/'v2_quality_report.json')
        self.state['status'] = report['status']
        if report['status'] != 'deliverable':
            earliest = report.get('earliest_stage',7)
            self.state['next_action'] = {'stage':earliest,'action':report['status'],
                'issues':report.get('issues',[]),'findings':report['model'].get('proposal',{}).get('findings',[])}
            if 2 <= earliest <= 6:
                self.gate(earliest)
                self.stage = 7
            raise Pending('D7 '+report['status']+'; see v2_quality_report.json')
        self.cli('stage','--from-stage',7)
        self.state.pop('next_action',None)

    def retest_behavior(self):
        from apply_verify import verify_behavior
        report = self.artifact('verification_report')
        cache = self.out/'v2_d6_retest.json'
        first = digest(report)
        if cache.exists() and read_json(cache).get('first_report') == first:
            return
        spec = read_json(self.out/'effective_runner.json')
        if self.spec.get('device_runner'):
            adb = spec['command'][:spec['command'].index('shell')]
            for remote, expected in ((spec['original_binary'],report['original_sha256']),
                                     (spec['patched_binary'],report['patched_sha256'])):
                measured = execute([*adb,'shell','sha256sum',remote]).split()
                if not measured or measured[0] != expected:
                    raise ValueError('device library changed before independent behavior retest')
        again = verify_behavior(spec,self.spec['binary'],self.patched)
        retest = {k:report[k] for k in ('plan_hash','original_sha256','patched_sha256')}
        retest['behavior'] = again
        write_report(cache,{'attempt_id':'independent-runner-'+first[:16],
                            'first_report':first,'verification_report':retest})
        self.event('independent_behavior_retest',status=again['status'])

    def check_issue(self, stage):
        reply = self.gate(stage)
        if reply:
            raise Pending('D%d requires %s; see v2_issue_feedback.json' % (stage,reply['decision']['action']))

    def verify(self):
        s = self.spec
        self.cli('verify-patch','--binary',s['binary'],'--patched-binary',self.patched)
        spec = read_json(s['runner_spec'])
        required = s.get('quality_targets',{}).get('required_inputs',[])
        inputs = list(dict.fromkeys([*spec['inputs'],*required]))
        spec['inputs'] = inputs
        if s.get('device_runner'):
            runner = s['device_runner']
            if not re.fullmatch(r'/data/local/tmp/[A-Za-z0-9_.-]+',runner):
                raise ValueError('expected an Android fixture runner in /data/local/tmp')
            adb = [s.get('adb','adb')]
            if s.get('device_serial'):
                adb += ['-s',s['device_serial']]
            bindings = {}
            for key, path in [('original_binary',s['binary']),('patched_binary',self.patched)]:
                sha = file_hash(path)
                remote = '/data/local/tmp/deobf-v2-'+sha+'.so'
                execute([*adb,'push',path,remote])
                output = execute([*adb,'shell','sha256sum',remote])
                if not output.split() or output.split()[0] != sha:
                    raise ValueError('device artifact SHA-256 mismatch')
                bindings[key] = remote
            spec.update(command=[*adb,'shell',runner,'{binary}','{input}'],inputs=inputs,
                        profile='device',timeout=spec.get('timeout',30),**bindings)
        elif 'original_binary' in spec or 'patched_binary' in spec:
            raise ValueError('local runners must use {binary}; for Android use device_runner')
        write_report(self.out/'effective_runner.json',spec)
        self.cli('verify-patch','--binary',s['binary'],'--patched-binary',self.patched,
                 '--runner-spec',self.out/'effective_runner.json')
        targets = dict(s.get('quality_targets',{}))
        targets.setdefault('required_inputs',inputs)
        if s.get('device_runner'):
            targets.setdefault('runner_profile','device')
        if s.get('fixture_path_check'):
            from demo_path_check import compare
            anchors = [r['source_block'] for r in self.artifact('transition_rules')['rules']]
            compare(s['binary'],self.patched,s['function'],inputs,anchors,self.out/'v2_path_check.json')
            targets['require_path_check'] = True
        elif 'buffer_path_check' in s:
            from buffer_path_check import buffer_size, compare
            table = self.artifact('instruction_table')
            verification = self.artifact('verification_report')
            size = buffer_size(s['buffer_path_check'])
            compare(s['binary'],self.patched,s['function'],table['function_range'],size,inputs,
                    verification,self.out/'v2_path_check.json')
            targets['require_path_check'] = True
            targets['required_path_check_method'] = 'unicorn_memory_access_sequence'
        write_report(self.out/'quality_targets.json',targets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('spec',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--d3',type=Path)
    parser.add_argument('--d2-strategy', help='override the spec D2 recipe selector')
    parser.add_argument('--config',type=Path,default=ROOT/'config/default.toml')
    parser.add_argument('--use-model',action='store_true')
    parser.add_argument('--saved-review',type=Path)
    parser.add_argument('--collect-fixture',action='store_true',help='collect missing D1/D3 on a configured teaching fixture')
    parser.add_argument('--verify-shard',action='store_true',help='rehash sealed D1 evidence, restoring from source if needed')
    parser.add_argument('--max-recollections',type=int,default=1)
    parser.add_argument('--model-timeout',type=int,default=180)
    args = parser.parse_args()
    if args.model_timeout <= 0:
        parser.error('--model-timeout must be positive')
    if not 0 <= args.max_recollections <= 3:
        parser.error('--max-recollections must be in 0..3')
    with attempt_lock(args.output):
        attempt = Attempt(args)
        try:
            attempt.prepare()
            while True:
                try:
                    attempt.finish()
                    break
                except Pending:
                    if not attempt.retry_capture():
                        raise
        except (Pending,ValueError,OSError,RuntimeError,sqlite3.Error) as exc:
            if attempt.state['status'] not in ('pending_script','pending_review') or attempt.stage < 7:
                attempt.state['status'] = 'pending'
            attempt.event('pending',detail=str(exc))
            print('D%d: %s' % (attempt.stage,exc),file=sys.stderr)
            return 2
        attempt.save()
        print(attempt.state['status'], attempt.out/'v2_quality_report.json')
        return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (KeyError,ValueError,OSError,RuntimeError,sqlite3.Error) as exc:
        print('error:',exc,file=sys.stderr)
        sys.exit(1)
