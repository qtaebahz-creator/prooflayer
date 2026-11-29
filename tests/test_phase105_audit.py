import json,pathlib,subprocess,sys,unittest
from unittest import mock
from milestones.phase105 import consolidation as A
from milestones.phase104 import external_recovery as E
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from tests import test_phase104_external_recovery as fixtures

class Phase105Tests(unittest.TestCase):
 def setUp(self):
  fixtures.Phase104Tests.setUp(self)
  self.original_fp=self.old_fp
  self.pin_challenge=None
  self.audit=self.d/'phase105-audit.json'
 def ready(self):
  old={'schema':'prooflayer-phase103-host-recovery-verification-v1','snapshot_sha256':self.origin['snapshot_sha256'],
       'created_utc':'2026-11-16T00:00:00Z','status':'SIGNED_PHASE102_RECOVERY_LINK_VERIFIED_HOST_INDEPENDENCE_NOT_PROVEN'}
  old['seal_sha256']=O.seal(old)
  self.original_verify.write_text(json.dumps(old))
  E.prepare(self.old,self.plan,self.request,self.pin,self.original_att,self.original_public,self.old_fp,self.original_verify,self.challenge)
  self.pin_challenge=P.digest(self.challenge)
  E.sign(self.challenge,self.plan,self.request,self.pin,self.new,self.prv,'correct-long-passphrase',self.receipt,'second PC','second recovery rehearsal')
  E.verify(self.challenge,self.plan,self.request,self.pin,self.new,self.receipt,self.pub,self.fp,output=self.report)
 def args(self):
  return dict(original_workspace=self.old,second_workspace=self.new,plan=self.plan,request=self.request,request_pin=self.pin,
   original_attestation=self.original_att,original_public_key=self.original_public,original_fingerprint=self.old_fp,
   original_report=self.original_verify,challenge=self.challenge,challenge_pin=self.pin_challenge,
   second_attestation=self.receipt,second_public_key=self.pub,second_fingerprint=self.fp,second_report=self.report)
 def test_01_policy(self):self.assertEqual(A.policy()['production'],'BLOCKED')
 def test_02_dr_not_ready(self):self.assertFalse(A.policy()['dr_ready'])
 def test_03_gates_count(self):self.assertEqual(len(A.GATES),14)
 def test_04_complete_assessment(self):
  self.ready();v=A.assess(**self.args());self.assertEqual(v['status'],A.STATUS)
 def test_05_pass_counts(self):
  self.ready();v=A.assess(**self.args());self.assertEqual((v['gates_pass'],v['gates_not_proven']),(6,8))
 def test_06_no_host_promotion(self):
  self.ready();self.assertEqual(A.assess(**self.args())['independent_host'],'NOT_PROVEN')
 def test_07_no_production_timing(self):
  self.ready();v=A.assess(**self.args());self.assertEqual(v['production_rto'],'NOT_PROVEN');self.assertEqual(v['production_rpo'],'NOT_PROVEN')
 def test_08_report_written(self):
  self.ready();A.assess(**self.args(),output=self.audit);self.assertTrue(self.audit.is_file())
 def test_09_report_verified(self):
  self.ready();A.assess(**self.args(),output=self.audit);self.assertIn('REVERIFIED',A.verify_report(self.audit,**self.args())['status'])
 def test_10_changed_report(self):
  self.ready();A.assess(**self.args(),output=self.audit);r=P.load(self.audit);r['production']='READY';self.audit.write_text(json.dumps(r))
  with self.assertRaises(ValueError):A.verify_report(self.audit,**self.args())
 def test_11_changed_source(self):
  self.ready();A.assess(**self.args(),output=self.audit);self.plan.write_text('modified')
  with self.assertRaises(ValueError):A.verify_report(self.audit,**self.args())
 def test_12_wrong_challenge_pin(self):
  self.ready();args=self.args();args['challenge_pin']='0'*64
  with self.assertRaises(ValueError):A.assess(**args)
 def test_13_pin_mandatory(self):
  self.ready();args=self.args();args['challenge_pin']='INVALID'
  with self.assertRaises(ValueError):A.assess(**args)
 def test_14_changed_signature(self):
  self.ready();v=P.load(self.receipt);v['signature_ed25519_hex']='00'*64;self.receipt.write_text(json.dumps(v))
  with self.assertRaises(ValueError):A.assess(**self.args())
 def test_15_original_context_changed(self):
  self.ready();c=P.load(self.challenge);c['phase103_original_verification_sha256']='1'*64;c['seal_sha256']=E.O.seal(c);self.challenge.write_text(json.dumps(c));args=self.args();args['challenge_pin']=P.digest(self.challenge)
  with self.assertRaises(ValueError):A.assess(**args)
 def test_16_no_overwrite(self):
  self.ready();A.assess(**self.args(),output=self.audit)
  with self.assertRaises(ValueError):A.assess(**self.args(),output=self.audit)
 def test_17_report_not_inside_workspace(self):
  self.ready()
  with self.assertRaises(ValueError):A.assess(**self.args(),output=self.old/'report.json')
 def test_18_different_cluster(self):
  self.ready();v=A.assess(**self.args());self.assertNotEqual(v['original_restored_cluster_id'],v['second_restored_cluster_id'])
 def test_19_digest_inventory(self):
  self.ready();v=A.assess(**self.args());self.assertEqual(len(v['artifact_sha256']),11)
 def test_20_no_secret(self):
  self.ready();v=A.assess(**self.args());self.assertNotIn('PRIVATE KEY',json.dumps(v));self.assertNotIn('correct-long-passphrase',json.dumps(v))
 def test_21_no_docker_in_source(self):
  text=pathlib.Path(A.__file__).read_text();self.assertNotIn('subprocess.',text);self.assertNotIn('docker run',text)
 def test_22_cli_validate(self):
  r=subprocess.run([sys.executable,'scripts/run-phase105-audit.py','validate'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_DOCKER',r.stdout)
 def test_23_cli_rehearse(self):
  r=subprocess.run([sys.executable,'scripts/run-phase105-audit.py','rehearse'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_MUTATION',r.stdout)
 def test_24_retained_previous(self):self.assertTrue(pathlib.Path('milestones/phase104/external_recovery.py').is_file())
 def test_25_missing_original_report(self):
  self.ready();self.original_verify.unlink()
  with self.assertRaises((OSError,ValueError)):A.assess(**self.args())
 def test_26_second_witness_pin(self):
  self.ready();a=self.args();a['second_fingerprint']='0'*64
  with self.assertRaises(ValueError):A.assess(**a)
