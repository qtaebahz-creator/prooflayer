import json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase109 import assessment as A
from milestones.phase108 import recovery as R
from milestones.phase107 import encrypted_backup as E
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
ROOT=pathlib.Path(__file__).resolve().parents[1]
CLI=ROOT/'scripts'/'run-phase109-dr.py'

class Phase109Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=pathlib.Path(t.name);self.media=self.root/'media';self.media.mkdir()
        (self.media/'snapshot.db').write_bytes(b'SYNTHETIC-ETCD-TEST'+b'0'*2000)
        h=P.digest(self.media/'snapshot.db')
        P._atomic_new(self.media/'snapshot-evidence.json',{'schema':P.SCHEMA,'stage':'snapshot',
            'snapshot_sha256':h,'test_value_sha256':'a'*64,'source_cluster_id':123,
            'disposable_key':'phase109-synthetic-key','image':'quay.io/coreos/etcd:v3.6.0'})
        man={'schema':R.M.SCHEMA,'status':'MEDIA_COPY_VERIFIED_IN_THIS_SESSION',
            'media_path':str(self.media.resolve()),'snapshot_sha256':h,
            'snapshot_evidence_sha256':P.digest(self.media/'snapshot-evidence.json'),
            'snapshot_size':(self.media/'snapshot.db').stat().st_size,'source_cluster_id':123,
            'test_value_sha256':'a'*64,'prior_phase92_cluster_id':456,'prior_phase93_cluster_id':789,
            'off_host':'NOT_PROVEN','production':'BLOCKED'}
        man['seal_sha256']=O.seal(man)
        P._atomic_new(self.media/'phase96-media-manifest.json',man)
        self.package=self.root/'encrypted';self.password='phase109 synthetic password'
        self.pin,_=E.create(self.media,self.package,self.password)
        self.plan=self.root/'plan.json';self.workspace=self.root/'workspace';self.out=self.root/'report.json'
        def mock_restore(w):
            r={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':h,
                'restored_container':'prooflayer-phase92-restore-1234567890abcdef',
                'restored_network':'prooflayer-phase92-restore-1234567890abcdef-net'}
            P._atomic_new(pathlib.Path(w)/'restore-evidence.json',r);return r
        def mock_verify(w):
            r={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS',
               'snapshot_sha256':h,'test_value_sha256':'a'*64,
               'source_cluster_id':123,'restored_cluster_id':4567,
               'restored_container':'prooflayer-phase92-restore-1234567890abcdef'}
            P._atomic_new(pathlib.Path(w)/'verification-evidence.json',r);return r
        for name,func in [('restore',mock_restore),('verify_live',mock_verify)]:
            x=patch.object(R.P,name,side_effect=func);x.start();self.addCleanup(x.stop)
    def prepare(self):return A.create_plan(self.package,self.pin,self.plan,'local safe lab only',15,60)
    def restore(self):self.prepare();R.exercise(self.package,self.pin,self.password,self.workspace,'local PC only')
    def assess(self):self.restore();return A.assess(self.package,self.pin,self.plan,self.workspace,self.out)
    def test_01_policy(self):self.assertEqual(A.policy()['production'],'BLOCKED')
    def test_02_plan(self):self.assertEqual(self.prepare()['schema'],A.PLAN_SCHEMA)
    def test_03_plan_reverify(self):self.prepare();self.assertEqual(A.check_plan(self.package,self.pin,self.plan)['drill_id'],'local safe lab only')
    def test_04_nonce(self):
        a=self.prepare();self.assertEqual(len(a['nonce']),64)
    def test_05_wrong_pin(self):self.prepare();self.assertRaises(ValueError,A.check_plan,self.package,'0'*64,self.plan)
    def test_06_plan_tamper(self):
        self.prepare();p=P.load(self.plan);p['proposed_rpo_objective_seconds']=0.01;self.plan.write_text(json.dumps(p))
        self.assertRaises(ValueError,A.check_plan,self.package,self.pin,self.plan)
    def test_07_bad_budget(self):self.assertRaises(ValueError,A.create_plan,self.package,self.pin,self.plan,'local lab',0,60)
    def test_08_bad_rpo(self):self.assertRaises(ValueError,A.create_plan,self.package,self.pin,self.plan,'local lab',10,float('nan'))
    def test_09_bad_drill_id(self):self.assertRaises(ValueError,A.create_plan,self.package,self.pin,self.plan,'x',10,60)
    def test_10_no_overwrite_plan(self):self.prepare();self.assertRaises(ValueError,self.prepare)
    def test_11_assess(self):self.assertEqual(self.assess()['status'],A.STATUS)
    def test_12_assess_report(self):r=self.assess();self.assertEqual(r['gates_pass'],4);self.assertEqual(r['gates_not_proven'],6)
    def test_13_scope(self):self.assertEqual(self.assess()['production_rto_target_met'],'NOT_PROVEN')
    def test_14_rpo_not_measured(self):self.assertIsNone(self.assess()['rpo_observed_seconds'])
    def test_15_local_time(self):self.assertGreaterEqual(self.assess()['lab_decrypt_restore_verify_seconds'],0)
    def test_16_verify_report(self):self.assess();self.assertIn('REVERIFIED',A.verify_report(self.package,self.pin,self.plan,self.workspace,self.out)['status'])
    def test_17_tampered_report(self):
        self.assess();r=P.load(self.out);r['production']='READY';self.out.write_text(json.dumps(r));self.assertRaises(ValueError,A.verify_report,self.package,self.pin,self.plan,self.workspace,self.out)
    def test_18_tampered_report_resealed(self):
        self.assess();r=P.load(self.out);r['production']='READY';r['seal_sha256']=O.seal(r);self.out.write_text(json.dumps(r));self.assertRaises(ValueError,A.verify_report,self.package,self.pin,self.plan,self.workspace,self.out)
    def test_19_snapshot_tamper(self):
        self.assess();(self.workspace/'snapshot.db').write_bytes(b'changed');self.assertRaises(ValueError,A.verify_report,self.package,self.pin,self.plan,self.workspace,self.out)
    def test_20_no_overwrite_report(self):self.assess();self.assertRaises(ValueError,A.assess,self.package,self.pin,self.plan,self.workspace,self.out)
    def test_21_no_report_in_package(self):
        self.restore();self.assertRaises(ValueError,A.assess,self.package,self.pin,self.plan,self.workspace,self.package/'report.json')
    def test_22_no_report_in_workspace(self):
        self.restore();self.assertRaises(ValueError,A.assess,self.package,self.pin,self.plan,self.workspace,self.workspace/'report.json')
    def test_23_budget_indicator(self):
        self.restore();p=P.load(self.plan);p['lab_scoped_duration_budget_seconds']=0.000001;p['seal_sha256']=O.seal(p);self.plan.write_text(json.dumps(p))
        r=A.assess(self.package,self.pin,self.plan,self.workspace,self.out);self.assertEqual(r['lab_budget_indicator'],'OVER_LAB_BUDGET')
        self.assertEqual(r['production_rto_target_met'],'NOT_PROVEN')
    def test_24_cli_validate(self):
        r=subprocess.run([sys.executable,str(CLI),'validate'],capture_output=True,text=True);self.assertEqual(r.returncode,0);self.assertIn('NO_DOCKER',r.stdout)
    def test_25_cli_rehearse(self):
        r=subprocess.run([sys.executable,str(CLI),'rehearse'],capture_output=True,text=True);self.assertEqual(r.returncode,0)
    def test_26_cli_ack_required(self):
        self.prepare();r=subprocess.run([sys.executable,str(CLI),'exercise','--package',str(self.package),'--trusted-manifest-sha256',self.pin,'--plan',str(self.plan),'--recovery-workspace',str(self.workspace),'--observer-label','local observer','--output',str(self.out)],capture_output=True,text=True)
        self.assertEqual(r.returncode,2);self.assertFalse(self.workspace.exists())
    def test_27_no_real_docker(self):
        self.assess();self.assertTrue((self.workspace/'phase108-encrypted-recovery-evidence.json').is_file())
    def test_28_original_unchanged(self):
        h=P.digest(self.media/'snapshot.db');self.assess();self.assertEqual(h,P.digest(self.media/'snapshot.db'))
    def test_29_cipher_unchanged(self):
        h=P.digest(self.package/'snapshot.db.aesgcm');self.assess();self.assertEqual(h,P.digest(self.package/'snapshot.db.aesgcm'))
    def test_30_evidence_unchanged(self):
        self.assess();self.assertEqual(A.verify_report(self.package,self.pin,self.plan,self.workspace,self.out)['dr_ready'],False)
    def test_31_exercise_api(self):
        self.prepare();r=A.exercise(self.package,self.pin,self.plan,self.workspace,self.out,'lab only',self.password);self.assertEqual(r['status'],A.STATUS)
    def test_32_exercise_already_existing(self):
        self.prepare();self.workspace.mkdir();self.assertRaises(ValueError,A.exercise,self.package,self.pin,self.plan,self.workspace,self.out,'lab only',self.password)
    def test_33_exercise_requires_valid_plan(self):
        self.assertRaises(ValueError,A.exercise,self.package,self.pin,self.plan,self.workspace,self.out,'lab only',self.password)
    def test_34_prior_retained(self):self.assertTrue((ROOT/'milestones/phase108'/'recovery.py').exists())
if __name__=='__main__':unittest.main()
