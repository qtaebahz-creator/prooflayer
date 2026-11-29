"""Phase102 mocked-Docker unit tests; NOT actual independent host attestation."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest import mock
from milestones.phase92 import restore as P
from milestones.phase102 import drill as D
from test_phase100_evidence import fixture
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase102-drill.py'
def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,capture_output=True,text=True)
class Phase102Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory();cls.p=pathlib.Path(cls.tmp.name)
  cls.inputs,cls.r98,cls.p=fixture(cls.p)
  cls.media=cls.inputs[1];cls.request=cls.inputs[8];cls.pin=P.digest(cls.request)
  cls.plan=cls.p/'phase102-handoff.json'
  D.prepare(cls.media,cls.request,cls.pin,cls.plan,'original host operator label')
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def fake_restore(self,w):
  src=P.load(w/'snapshot-evidence.json')
  data={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':src['snapshot_sha256'],'restored_container':'prooflayer-phase92-restore-test','restored_network':'prooflayer-phase92-restore-test-net'}
  P._atomic_new(w/'restore-evidence.json',data);return data
 def fake_verify(self,w):
  src=P.load(w/'snapshot-evidence.json')
  data={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS','snapshot_sha256':src['snapshot_sha256'],'test_value_sha256':src['test_value_sha256'],'restored_cluster_id':123456789123456789,'restored_container':'prooflayer-phase92-restore-test'}
  P._atomic_new(w/'verification-evidence.json',data);return data
 def run_drill(self):
  w=self.p/('phase102-workspace-'+str(len(list(self.p.glob('phase102-workspace-*')))))
  with mock.patch.object(P,'restore',side_effect=self.fake_restore),mock.patch.object(P,'verify_live',side_effect=self.fake_verify):
   result=D.drill(self.media,self.request,self.pin,self.plan,w,'second host operator label')
  return w,result
 def test_01_policy(self):self.assertEqual(D.policy()['production'],'BLOCKED')
 def test_02_dr(self):self.assertFalse(D.policy()['dr_ready'])
 def test_03_no_independence(self):self.assertEqual(D.policy()['host_independence'],'NOT_PROVEN')
 def test_04_no_rto(self):self.assertEqual(D.policy()['rto'],'NOT_PROVEN')
 def test_05_no_rpo(self):self.assertEqual(D.policy()['rpo'],'NOT_PROVEN')
 def test_06_no_encryption(self):self.assertEqual(D.policy()['encryption_at_rest'],'NOT_PROVEN')
 def test_07_plan(self):self.assertEqual(D.plan_verify(self.plan,self.request,self.pin,self.media)['status'],'HANDOFF_PLAN_CREATED')
 def test_08_plan_without_media(self):self.assertEqual(D.plan_verify(self.plan,self.request,self.pin)['phase'],102)
 def test_09_wrong_pin(self):self.assertRaises(ValueError,D.plan_verify,self.plan,self.request,'0'*64)
 def test_10_invalid_pin(self):self.assertRaises(ValueError,D.plan_verify,self.plan,self.request,'wrong')
 def test_11_bad_label(self):self.assertRaises(ValueError,D.prepare,self.media,self.request,self.pin,self.p/'bad-plan','x')
 def test_12_plan_no_overwrite(self):self.assertRaises(ValueError,D.prepare,self.media,self.request,self.pin,self.plan,'valid source')
 def test_13_plan_tamper(self):
  p=self.p/'tampered-plan.json';data=P.load(self.plan);data['nonce']='0'*64;p.write_text(json.dumps(data));self.assertRaises(ValueError,D.plan_verify,p,self.request,self.pin)
 def test_14_drill(self):
  w,r=self.run_drill();self.assertEqual(r['status'],D.STATUS);self.assertEqual(D.verify_report(w,self.plan,self.request,self.pin,self.media)['production'],'BLOCKED')
 def test_15_durations(self):
  _,r=self.run_drill();self.assertIsInstance(r['restore_to_verified_key_seconds'],float);self.assertGreaterEqual(r['local_preflight_plus_restore_and_verification_seconds'],0)
 def test_16_report_no_attestation(self):
  _,r=self.run_drill();self.assertFalse(r['second_host_independently_attested'])
 def test_17_no_rpo(self):
  _,r=self.run_drill();self.assertTrue(r['rpo_not_measured'])
 def test_18_no_prod_rto(self):
  _,r=self.run_drill();self.assertTrue(r['rto_not_production'])
 def test_19_source_preserved(self):
  h=P.digest(self.media/'snapshot.db');self.run_drill();self.assertEqual(h,P.digest(self.media/'snapshot.db'))
 def test_20_reject_same_label(self):
  w=self.p/'same-label-drill';self.assertRaises(ValueError,D.drill,self.media,self.request,self.pin,self.plan,w,'original host operator label');self.assertFalse(w.exists())
 def test_21_no_overwrite(self):
  w,r=self.run_drill();self.assertRaises(ValueError,D.drill,self.media,self.request,self.pin,self.plan,w,'second host')
 def test_22_report_tamper(self):
  w,r=self.run_drill();f=w/'phase102-host-drill-evidence.json';data=P.load(f);data['production']='READY';f.write_text(json.dumps(data));self.assertRaises(ValueError,D.verify_report,w,self.plan,self.request,self.pin)
 def test_23_report_restore_tamper(self):
  w,r=self.run_drill();(w/'verification-evidence.json').write_text('{}');self.assertRaises(ValueError,D.verify_report,w,self.plan,self.request,self.pin)
 def test_24_wrong_plan(self):
  w,r=self.run_drill();self.assertRaises(ValueError,D.verify_report,w,self.plan,self.request,'0'*64)
 def test_25_reverify_without_media(self):
  w,r=self.run_drill();self.assertEqual(D.verify_report(w,self.plan,self.request,self.pin)['status'],'HOST_DRILL_EVIDENCE_REVERIFIED_INDEPENDENCE_NOT_PROVEN')
 def test_26_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
 def test_27_cli_rehearse(self):self.assertEqual(cli('rehearse').returncode,0)
 def test_28_cli_inspect(self):self.assertEqual(cli('inspect','--plan',self.plan,'--request',self.request,'--trusted-request-sha256',self.pin,'--media-directory',self.media).returncode,0)
 def test_29_cli_drill_ack(self):
  w=self.p/'cli-unacked';result=cli('drill','--plan',self.plan,'--request',self.request,'--trusted-request-sha256',self.pin,'--media-directory',self.media,'--recovery-workspace',w,'--observer-host-label','other host')
  self.assertNotEqual(result.returncode,0);self.assertFalse(w.exists())
 def test_30_prior_phase_kept(self):self.assertTrue((ROOT/'milestones/phase101/recovery.py').is_file())
