import sys, unittest
from apply_verify import verify_behavior
from model_policy import real_behavior_difference


class ObservableChecksTest(unittest.TestCase):
    def run_outputs(self, left, right, fields=None):
        script = ('import sys; print("RESULT:1"); '
                  'sys.stdout.write(%r if sys.argv[1]=="original" else %r)' % (left, right))
        spec = {'command': [sys.executable, '-c', script, '{binary}'], 'inputs': [1]}
        if fields is not None:
            spec['observable_fields'] = fields
        return verify_behavior(spec, 'original', 'patched')

    def test_observable_whitelist_and_legacy_result(self):
        left = 'OBSERVABLES: {"state":{"first":0,"second":null},"ignore":10}\n'
        right = 'OBSERVABLES: {"state":{"second":null,"first":0},"ignore":11}\n'
        old = self.run_outputs(left, right)
        self.assertEqual(old['status'], 'passed')
        self.assertEqual(set(old['cases'][0]), {'input', 'original', 'patched', 'match'})
        compared = self.run_outputs(left, right, ['state'])
        self.assertEqual(compared['status'], 'passed')
        checks = compared['cases'][0]['observable_comparison']
        self.assertEqual(checks['status'], 'match')
        self.assertEqual(list(checks['fields']), ['state'])

    def test_missing_unreadable_and_asymmetric_measurements(self):
        valid = 'OBSERVABLES: {"state":null}\n'
        invalid = ['', 'OBSERVABLES: {"missing":null}\n', 'OBSERVABLES: not-json\n',
                   'OBSERVABLES: {"state":3,"state":4}\n', valid+valid]
        for output in invalid:
            with self.subTest(output=output):
                reported = self.run_outputs(output, valid, ['state'])
                case = reported['cases'][0]
                self.assertEqual(reported['status'], 'failed')
                self.assertFalse(case['match'])
                self.assertFalse(real_behavior_difference(case))
                self.assertEqual(case['observable_comparison']['fields']['state'],
                                 {'status': 'unknown', 'patched': None})

    def test_known_observable_difference_is_a_behavior_difference(self):
        result = self.run_outputs('OBSERVABLES: {"state":true}\n',
                                  'OBSERVABLES: {"state":1}\n', ['state'])
        case = result['cases'][0]
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(case['original']['return_value'], case['patched']['return_value'])
        self.assertEqual(case['observable_comparison']['status'], 'different')
        self.assertTrue(real_behavior_difference(case))
class TestBehavior(unittest.TestCase):
    def test_success(self):
        spec={'command':[sys.executable,'-c','print("RESULT:"+"{input}")','{binary}'],'inputs':[0,-1]}
        self.assertEqual(verify_behavior(spec,'a','b')['status'],'passed')
    def test_failure(self):
        spec={'command':[sys.executable,'-c','print("RESULT:1" if "{binary}" == "a" else "RESULT:2")'],'inputs':[1]}
        self.assertEqual(verify_behavior(spec,'a','b')['status'],'failed')
    def test_unavailable(self):
        self.assertEqual(verify_behavior({'command':['missing-runner-xyz'],'inputs':[1]},'a','b')['status'],'not_run')
if __name__ == '__main__': unittest.main()

class TestApply(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from pathlib import Path
        from static_export import export
        from apply_verify import sha
        from probe import digest
        fixture=Path(__file__).parent / 'tests/fixtures/lesson_score'
        cls.binary=fixture / 'libflatten_fla_android.so'
        cls.table,cls.cfg=export(fixture / 'lesson_score_trace_disasm.txt',sha(cls.binary.read_bytes()),'lesson_score',cls.binary)
        cls.structure={'selected_candidate':'0x1604','candidates':[{'hub':'0x1604','dispatcher_blocks':['0x1604']}]}
        first=cls.table['instructions'][0]
        cls.plan={'binary_id':sha(cls.binary.read_bytes()),'function':'lesson_score','strategy':'arm64_direct_edges_v1','input_hashes':{'instruction_table':digest(cls.table),'static_cfg':digest(cls.cfg),'structure_candidates':digest(cls.structure)},'unresolved':[], 'entries':[{'status':'ready','audit':{'passed':True},'patches':[{'site':first['module_offset'],'old_bytes':first['bytes'],'new_bytes':'02000014','kind':'b','condition':None,'target':'0x1604'}]}]}
    def test_apply_and_rollback(self):
        import tempfile
        from pathlib import Path
        from apply_verify import apply_plan, sha
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'patched.so'; before=sha(self.binary.read_bytes())
            result=apply_plan(self.binary,self.plan,out,self.table,self.cfg,self.structure)
            self.assertTrue(result['rollback_ok']); self.assertEqual(before,sha(self.binary.read_bytes()))
            self.assertNotEqual(before,sha(out.read_bytes()))
            self.assertEqual(result['static_checks']['reachable_dispatcher_blocks'],1)
            self.assertEqual(result['patched_instruction_table']['instructions'][0]['mnemonic'],'b')
    def test_cleanup_on_edge_and_reject_stale(self):
        import copy, tempfile
        from pathlib import Path
        from apply_verify import apply_plan
        plan=copy.deepcopy(self.plan); patch=plan['entries'][0]['patches'][0]
        site=int(patch['site'],16); patch['new_bytes']='01000014'; patch['target']=hex(site+4)
        plan['cleanup']={'version':1,'entries':[{'site':hex(site),'old_bytes':'01000014','new_bytes':'1f2003d5','kind':'nop'}], 'unresolved':[]}
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'patched.so'
            result=apply_plan(self.binary,plan,out,self.table,self.cfg,self.structure)
            self.assertTrue(result['rollback_ok'])
            self.assertEqual(result['patched_instruction_table']['instructions'][0]['mnemonic'],'nop')
            plan['cleanup']['entries'][0]['old_bytes']='02000014'
            with self.assertRaises(ValueError): apply_plan(self.binary,plan,out,self.table,self.cfg,self.structure)

    def test_rejections(self):
        import tempfile, copy
        from pathlib import Path
        from apply_verify import apply_plan
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'patched.so'
            for mutate in ('old','hash','status','target'):
                plan=copy.deepcopy(self.plan)
                if mutate=='old': plan['entries'][0]['patches'][0]['old_bytes']='00000000'
                if mutate=='hash': plan['binary_id']='0'*64
                if mutate=='status': plan['entries'][0]['status']='unresolved'
                if mutate=='target': plan['entries'][0]['patches'][0]['target']='0x1608'
                with self.subTest(mutate=mutate), self.assertRaises(ValueError): apply_plan(self.binary,plan,out,self.table,self.cfg,self.structure)
                self.assertFalse(out.exists())
    def test_incomplete_plan_reports_upstream_source(self):
        import copy, tempfile
        from pathlib import Path
        from apply_verify import apply_plan
        plan=copy.deepcopy(self.plan)
        plan['unresolved']=[{'source_block':'0x1964','reason':'unsupported_instruction:0x1968:mvn'}]
        with tempfile.TemporaryDirectory() as d, self.assertRaisesRegex(ValueError, 'first 0x1964: unsupported_instruction:0x1968:mvn'):
            apply_plan(self.binary,plan,Path(d)/'patched.so',self.table,self.cfg,self.structure)
