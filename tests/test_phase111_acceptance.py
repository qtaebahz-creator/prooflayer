import copy,json,pathlib,shutil,subprocess,sys,tempfile,unittest
from unittest import mock
from milestones.phase111 import acceptance as A
from milestones.phase95 import offhost as O
ROOT=pathlib.Path(__file__).resolve().parents[1]
CLI=ROOT/'scripts/run-phase111-acceptance.py'
class Phase111Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.d=pathlib.Path(temp.name);self.root=self.d/'source';self.root.mkdir()
        for rel in A.ROOT_FILES:
            target=self.root/rel;target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/rel,target)
        self.out=self.d/'acceptance.json'
    def test_01_manifest(self):self.assertEqual(len(A.source_hashes(ROOT)),len(A.ROOT_FILES))
    def test_02_production_blocked(self):self.assertEqual(A.integration_contract(ROOT)['production'],'BLOCKED')
    def test_03_dr_blocked(self):self.assertIn('BLOCKED',A.integration_contract(ROOT)['phase109_dr_policy'])
    def test_04_ha_blocked(self):self.assertEqual(A.integration_contract(ROOT)['runtime_ha'],'NOT_PROVEN')
    def test_05_missing_source(self):
        (self.root/'milestones/phase110/readiness.py').unlink()
        self.assertRaises(ValueError,A.source_hashes,self.root)
    def test_06_no_overwrite(self):
        self.out.write_text('preserve')
        self.assertRaises(ValueError,A._new_output,self.root,self.out)
        self.assertEqual(self.out.read_text(),'preserve')
    def test_07_no_source_report(self):self.assertRaises(ValueError,A._new_output,self.root,self.root/'report.json')
    def test_08_no_nonexistent_parent(self):self.assertRaises(ValueError,A._new_output,self.root,self.d/'missing'/'report.json')
    def test_09_source_mutation_changes_hash(self):
        before=A.source_hashes(self.root)
        with (self.root/'milestones/phase110/readiness.py').open('ab') as f:f.write(b'#changed')
        self.assertNotEqual(before,A.source_hashes(self.root))
    def test_10_contract_only_not_accepted(self):
        a=A.assess(ROOT,False)
        self.assertFalse(a['ready_for_production']);self.assertEqual(a['test_execution'],'NOT_EXECUTED')
    def test_11_scope(self):self.assertEqual(A.assess(ROOT,False)['scope'],'OFFLINE_TEST_INTEGRATION_ONLY')
    def test_12_no_docker_assertion(self):self.assertEqual(A.assess(ROOT,False)['real_docker_restore'],'NOT_EXECUTED')
    def test_13_runtime_not_proven(self):self.assertEqual(A.assess(ROOT,False)['application_end_to_end'],'NOT_PROVEN')
    def test_14_verify_missing(self):self.assertRaises(ValueError,A.verify,ROOT,self.out)
    def test_15_wrong_seal(self):
        fake=self._fake_report();fake['seal_sha256']='f'*64;self.out.write_text(json.dumps(fake))
        self.assertRaises(ValueError,A.verify,ROOT,self.out)
    def test_16_reseal_cannot_promote(self):
        fake=self._fake_report();fake['production']='READY';fake['seal_sha256']=O.seal(fake)
        self.out.write_text(json.dumps(fake));self.assertRaises(ValueError,A.verify,ROOT,self.out)
    def test_17_source_change_invalidates(self):
        fake=self._fake_report();self.out.write_text(json.dumps(fake))
        with mock.patch.object(A,'source_hashes',return_value={'unexpected':'modified'}):
            self.assertRaises(ValueError,A.verify,ROOT,self.out)
    def test_18_cli_contract_safe(self):
        r=subprocess.run([sys.executable,'-B',str(CLI),'--help'],capture_output=True,text=True,timeout=15)
        self.assertEqual(r.returncode,0);self.assertIn('verify-report',r.stdout)
    def _fake_report(self):
        d=A.assess(ROOT,False)
        d['test_execution']='COMPLETED';d['acceptance']='OFFLINE_ONLY_WITH_UNPROVEN_RUNTIME_GATES'
        d['suites']={name:{'tests_run':n,'tests_passed':n,'tests_skipped':0,'status':'PASS','limitation':None} for name,n in A.EXPECTED.items()}
        d['created_utc']='2026-11-17T00:00:00+00:00';d['seal_sha256']=O.seal(d)
        return d
if __name__=='__main__':unittest.main()
