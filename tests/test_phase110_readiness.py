import copy,json,pathlib,shutil,subprocess,sys,tempfile,unittest
from milestones.phase110 import readiness as A
from milestones.phase95 import offhost as O
ROOT=pathlib.Path(__file__).resolve().parents[1]
CLI=ROOT/'scripts'/'run-phase110-readiness.py'

class Phase110ReadinessTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=pathlib.Path(t.name);self.src=self.root/'src';self.src.mkdir()
        for rel in A.FILES:
            dest=self.src/rel;dest.parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(ROOT/rel,dest)
        self.report=self.root/'report.json'
    def run_cli(self,*args):
        return subprocess.run([sys.executable,str(CLI),*args],capture_output=True,text=True,timeout=30)
    def edit(self,rel,callback):
        p=self.src/rel;d=json.loads(p.read_text());callback(d);p.write_text(json.dumps(d))
    def test_01_real_root_policy(self):self.assertEqual(A.assess(ROOT)['offline_static_policy'],'PASS')
    def test_02_base_policy(self):self.assertEqual(A.assess(self.src)['offline_static_policy'],'PASS')
    def test_03_production_blocked(self):self.assertEqual(A.assess(self.src)['production'],'BLOCKED')
    def test_04_no_ha_assertions(self):self.assertTrue(all(v=='NOT_PROVEN' for v in A.assess(self.src)['production_gates'].values()))
    def test_05_tls_fail_closed(self):
        self.edit('milestones/phase67/security-template.json',lambda d:d['etcd'].update(peer_tls_required=False))
        self.assertEqual(A.assess(self.src)['offline_static_policy'],'BLOCKED')
    def test_06_rest_auth_fail_closed(self):
        self.edit('milestones/phase67/security-template.json',lambda d:d['patroni'].update(rest_auth_required=False))
        self.assertEqual(A.assess(self.src)['offline_static_policy'],'BLOCKED')
    def test_07_fencing_fail_closed(self):
        self.edit('milestones/phase67/fencing-contract.json',lambda d:d.update(unknown_outcome='ALLOW'))
        self.assertEqual(A.assess(self.src)['offline_static_policy'],'BLOCKED')
    def test_08_live_fencing_falsely_claimed(self):
        self.edit('milestones/phase67/fencing-contract.json',lambda d:d.update(scope='LIVE'))
        self.assertEqual(A.assess(self.src)['offline_static_policy'],'BLOCKED')
    def test_09_live_inventory_falsely_claimed(self):
        self.edit('milestones/phase67/inventory-template.json',lambda d:d.update(scope='DEPLOYED'))
        self.assertEqual(A.assess(self.src)['offline_static_policy'],'BLOCKED')
    def test_10_missing_source_rejected(self):
        (self.src/'milestones/phase109/assessment.py').unlink()
        self.assertRaises(ValueError,A.assess,self.src)
    def test_11_source_symlink_rejected(self):
        p=self.src/'milestones/phase109/assessment.py';p.unlink()
        try:p.symlink_to(ROOT/'milestones/phase109/assessment.py')
        except (OSError,NotImplementedError):self.skipTest('symlink not available')
        self.assertRaises(ValueError,A.assess,self.src)
    def test_12_create_new_report(self):
        r=A.create_report(self.src,self.report)
        self.assertEqual(r['schema'],A.SCHEMA)
        self.assertTrue(self.report.is_file())
    def test_13_report_reverification(self):
        A.create_report(self.src,self.report)
        self.assertEqual(A.verify_report(self.src,self.report)['production'],'BLOCKED')
    def test_14_no_overwrite(self):
        A.create_report(self.src,self.report)
        self.assertRaises(ValueError,A.create_report,self.src,self.report)
    def test_15_source_inside_blocked(self):
        self.assertRaises(ValueError,A.create_report,self.src,self.src/'new-report.json')
    def test_16_source_edit_invalidates_report(self):
        A.create_report(self.src,self.report)
        p=self.src/'milestones/phase109/assessment.py';p.write_bytes(p.read_bytes()+b'\n# alteration\n')
        self.assertRaises(ValueError,A.verify_report,self.src,self.report)
    def test_17_report_edit_invalidates_report(self):
        A.create_report(self.src,self.report)
        d=json.loads(self.report.read_text());d['production']='READY';self.report.write_text(json.dumps(d))
        self.assertRaises(ValueError,A.verify_report,self.src,self.report)
    def test_18_report_reseal_cannot_promote(self):
        A.create_report(self.src,self.report)
        d=json.loads(self.report.read_text());d['production']='READY';d['seal_sha256']=O.seal(d)
        self.report.write_text(json.dumps(d));self.assertRaises(ValueError,A.verify_report,self.src,self.report)
    def test_19_cli_validate(self):
        r=self.run_cli('validate','--root',str(self.src))
        self.assertEqual(r.returncode,0);self.assertIn('PRODUCTION: BLOCKED',r.stdout)
    def test_20_cli_inventory_verify(self):
        x=self.run_cli('inventory','--root',str(self.src),'--output',str(self.report));self.assertEqual(x.returncode,0,x.stdout+x.stderr)
        y=self.run_cli('verify-report','--root',str(self.src),'--report',str(self.report));self.assertEqual(y.returncode,0,y.stdout+y.stderr)
    def test_21_bad_policy_cli_exit(self):
        self.edit('milestones/phase67/security-template.json',lambda d:d['network'].update(default_deny=False))
        self.assertEqual(self.run_cli('validate','--root',str(self.src)).returncode,2)
    def test_22_no_private_key_material_in_report(self):
        d=A.assess(self.src)
        self.assertNotIn('PRIVATE KEY',json.dumps(d))
        self.assertEqual(len(d['source_files_sha256']),len(A.FILES))
    def test_23_prior_phase_retained(self):
        self.assertTrue((ROOT/'scripts/run-phase109-dr.py').exists())
    def test_24_invalid_evidence(self):
        self.edit('milestones/phase67/evidence-register.json',lambda d:d['required'][0].update(status='UNDEFINED'))
        self.assertRaises(ValueError,A.assess,self.src)
    def test_25_no_secret_file_scan(self):
        self.assertTrue(all(not x.endswith(('.pem','.key','.db')) for x in A.FILES))
    def test_26_no_runtime_execution(self):
        r=A.assess(self.src)
        self.assertFalse(r['security_ha_ready']);self.assertEqual(r['docker_storage_encryption'],'NOT_PROVEN')

if __name__=='__main__':unittest.main()
