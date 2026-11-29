"""Phase101 offline fixtures and mocked Docker restore; not a real-host test."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest import mock
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase97 import custody as C
from milestones.phase101 import recovery as R
from test_phase100_evidence import fixture

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase101-recovery.py'
def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,capture_output=True,text=True)

class Phase101Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory()
  cls.p=pathlib.Path(cls.tmp.name)
  cls.inputs,cls.r98,cls.p=fixture(cls.p)
  cls.media=cls.inputs[1];cls.request=cls.inputs[8];cls.pin=P.digest(cls.request)
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def fake_restore(self,w):
  src=P.load(w/'snapshot-evidence.json')
  data={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':src['snapshot_sha256'],'restored_container':'prooflayer-phase92-restore-test','restored_network':'prooflayer-phase92-restore-test-net'}
  P._atomic_new(w/'restore-evidence.json',data)
  return data
 def fake_verify(self,w):
  src=P.load(w/'snapshot-evidence.json')
  data={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS','snapshot_sha256':src['snapshot_sha256'],'test_value_sha256':src['test_value_sha256'],'restored_cluster_id':123456789123456789,'restored_container':'prooflayer-phase92-restore-test'}
  P._atomic_new(w/'verification-evidence.json',data)
  return data
 def run_exercise(self,folder=None):
  if folder is None:folder=self.p/('recovery-'+str(len(list(self.p.glob('recovery-*')))))
  with mock.patch.object(P,'restore',side_effect=self.fake_restore),mock.patch.object(P,'verify_live',side_effect=self.fake_verify):
   report=R.exercise(self.media,self.request,self.pin,folder,'fixture host operator claim')
  return folder,report
 def test_01_policy(self):self.assertEqual(R.policy()['production'],'BLOCKED')
 def test_02_local_rto_unproven(self):self.assertEqual(R.policy()['rto'],'NOT_PROVEN')
 def test_03_rpo_unproven(self):self.assertEqual(R.policy()['rpo'],'NOT_PROVEN')
 def test_04_independence_unproven(self):self.assertEqual(R.policy()['independent_host'],'NOT_PROVEN')
 def test_05_inspect(self):self.assertEqual(R.inspect(self.media,self.request,self.pin)['status'],'PORTABLE_REQUEST_SNAPSHOT_SHA256_VERIFIED_NO_HOST_CLAIM')
 def test_06_invalid_pin(self):self.assertRaises(ValueError,R.inspect,self.media,self.request,'placeholder')
 def test_07_wrong_pin(self):self.assertRaises(ValueError,R.inspect,self.media,self.request,'0'*64)
 def test_08_valid_restore(self):
  w,r=self.run_exercise();self.assertEqual(r['status'],R.STATUS);self.assertEqual(R.verify_report(w,self.request,self.pin)['status'],'PHASE101_OFFLINE_EVIDENCE_REVERIFIED_NOT_HOST_ATTESTED')
 def test_09_restore_timing_scoped(self):
  w,r=self.run_exercise();self.assertIsInstance(r['disposable_restore_to_verified_kv_seconds'],float);self.assertFalse(r['timing_is_production_rto'])
 def test_10_report_no_rpo(self):
  w,r=self.run_exercise();self.assertFalse(r['rpo_measured']);self.assertEqual(r['rpo'],'NOT_PROVEN')
 def test_11_report_no_host_attestation(self):
  w,r=self.run_exercise();self.assertFalse(r['host_identity_independently_attested'])
 def test_12_source_unchanged(self):
  pre=P.digest(self.media/'snapshot.db');self.run_exercise();self.assertEqual(pre,P.digest(self.media/'snapshot.db'))
 def test_13_report_no_secret(self):
  w,r=self.run_exercise();self.assertNotIn('disposable_key',str(r));self.assertNotIn('private_key',str(r))
 def test_14_no_overwrite(self):
  w,r=self.run_exercise();self.assertRaises(ValueError,R.exercise,self.media,self.request,self.pin,w,'fixture host')
 def test_15_wrong_observer(self):self.assertRaises(ValueError,R.exercise,self.media,self.request,self.pin,self.p/'bad-label','x')
 def test_16_wrong_snapshot(self):
  # Reject different request digest before any workspace creation.
  w=self.p/'wrong-pin-workspace';self.assertRaises(ValueError,R.exercise,self.media,self.request,'0'*64,w,'valid observer');self.assertFalse(w.exists())
 def test_17_reject_tampered_report(self):
  w,r=self.run_exercise();p=w/'phase101-recovery-evidence.json';data=P.load(p);data['production']='READY';p.write_text(json.dumps(data));self.assertRaises(ValueError,R.verify_report,w,self.request,self.pin)
 def test_18_reject_snapshot_changed(self):
  w,r=self.run_exercise();(w/'snapshot.db').write_bytes(b'altered');self.assertRaises(ValueError,R.verify_report,w,self.request,self.pin)
 def test_19_reject_verification_evidence_changed(self):
  w,r=self.run_exercise();(w/'verification-evidence.json').write_text('{}');self.assertRaises(ValueError,R.verify_report,w,self.request,self.pin)
 def test_20_verify_with_media(self):
  w,r=self.run_exercise();self.assertEqual(R.verify_report(w,self.request,self.pin,self.media)['production'],'BLOCKED')
 def test_21_reject_second_cluster_identity(self):
  w=self.p/'recovery-bad-cluster'
  def fake_bad(w):
   result=self.fake_verify(w);result['restored_cluster_id']=P.load(w/'snapshot-evidence.json')['source_cluster_id'];return result
  with mock.patch.object(P,'restore',side_effect=self.fake_restore),mock.patch.object(P,'verify_live',side_effect=fake_bad):
   self.assertRaises(ValueError,R.exercise,self.media,self.request,self.pin,w,'valid observer')
 def test_22_docker_not_called_on_inspect(self):
  with mock.patch.object(P,'exec_checked',side_effect=AssertionError('docker forbidden')):R.inspect(self.media,self.request,self.pin)
 def test_23_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
 def test_24_cli_rehearse(self):self.assertEqual(cli('rehearse').returncode,0)
 def test_25_cli_inspect(self):
  result=cli('inspect','--media-directory',self.media,'--request',self.request,'--trusted-request-sha256',self.pin)
  self.assertEqual(result.returncode,0,result.stderr)
 def test_26_cli_ack_required(self):
  result=cli('exercise','--media-directory',self.media,'--request',self.request,'--trusted-request-sha256',self.pin,'--recovery-workspace',self.p/'cli-noack','--observer-label','fixture host')
  self.assertNotEqual(result.returncode,0);self.assertFalse((self.p/'cli-noack').exists())
 def test_27_verify_report_requires_pin(self):
  w,r=self.run_exercise();self.assertRaises(ValueError,R.verify_report,w,self.request,'wrong')
 def test_28_readonly_from_media(self):
  w,r=self.run_exercise();self.assertEqual(r['snapshot_sha256'],P.digest(self.media/'snapshot.db'))
 def test_29_no_source_docker_mutation_calls(self):
  source=(ROOT/'milestones/phase101/recovery.py').read_text()
  self.assertNotIn("'docker','stop'",source);self.assertNotIn("'docker','rm'",source)
 def test_30_prior_phase_retained(self):self.assertTrue((ROOT/'milestones/phase100/evidence.py').is_file())
