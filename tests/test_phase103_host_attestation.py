import contextlib, json, pathlib, subprocess, sys, tempfile, unittest
from unittest import mock
from milestones.phase103 import host_attestation as H
from milestones.phase98 import attestation as A
from milestones.phase92 import restore as P

class Phase103Tests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
  d=pathlib.Path(self.tmp.name); self.d=d; self.w=d/'recovery';self.w.mkdir()
  self.plan=d/'plan.json';self.plan.write_text('plan')
  self.req=d/'request.json';self.req.write_text('request')
  self.prior=self.w/'phase102-host-drill-evidence.json'
  self.pin=P.digest(self.req)
  self.report={'schema':__import__('milestones.phase102.drill',fromlist=['SCHEMA']).SCHEMA,
    'status':__import__('milestones.phase102.drill',fromlist=['STATUS']).STATUS,'production':'BLOCKED',
    'second_host_independently_attested':False,'snapshot_sha256':'a'*64,
    'restored_cluster_id':123,'restored_test_value_sha256':'b'*64,
    'restore_to_verified_key_seconds':4.2,'local_preflight_plus_restore_and_verification_seconds':4.4}
  self.prior.write_text(json.dumps(self.report))
  self.patch=mock.patch.object(H.D,'verify_report',return_value={'status':'HOST_DRILL_EVIDENCE_REVERIFIED_INDEPENDENCE_NOT_PROVEN'})
  self.patch.start();self.addCleanup(self.patch.stop)
  self.priv=d/'priv.pem';self.pub=d/'pub.pem'
  self.fp=A.keygen(self.priv,self.pub,'a-secure-test-passphrase')
  self.att=d/'signed.json';self.out=d/'verified.json'
 def sign(self):return H.attest(self.w,self.plan,self.req,self.pin,self.priv,'a-secure-test-passphrase',self.att,'local Windows lab','operator describes same host')
 def verify(self,**kw):return H.verify(self.w,self.plan,self.req,self.pin,self.att,self.pub,kw.get('fingerprint',self.fp),output=kw.get('output'))
 def test_01_policy_fail_closed(self):
  p=H.policy();self.assertEqual(p['production'],'BLOCKED');self.assertFalse(p['dr_ready'])
 def test_02_no_independence(self):self.assertEqual(H.policy()['independent_host'],'NOT_PROVEN')
 def test_03_no_rto(self):self.assertEqual(H.policy()['production_rto'],'NOT_PROVEN')
 def test_04_no_rpo(self):self.assertEqual(H.policy()['production_rpo'],'NOT_PROVEN')
 def test_05_encryption_not_proven(self):self.assertEqual(H.policy()['encryption_at_rest'],'NOT_PROVEN')
 def test_06_signature_valid(self):self.sign();self.assertTrue(self.verify()['signature_validated'])
 def test_07_report_generated(self):self.sign();self.verify(output=self.out);self.assertTrue(self.out.is_file())
 def test_08_report_reverified(self):self.sign();self.verify(output=self.out);self.assertIn('REVERIFIED',H.verify_report(self.out,self.w,self.plan,self.req,self.pin,self.att,self.pub,self.fp)['status'])
 def test_09_wrong_fp(self):
  self.sign()
  with self.assertRaisesRegex(ValueError,'untrusted_witness_key'):self.verify(fingerprint='0'*64)
 def test_10_missing_pin(self):
  self.sign()
  with self.assertRaises(ValueError):self.verify(fingerprint='INVALID')
 def test_11_invalid_request(self):
  with self.assertRaisesRegex(ValueError,'trusted_request_digest'):H.attest(self.w,self.plan,self.req,'NOT-PIN',self.priv,'a-secure-test-passphrase',self.att,'test','valid observation')
 def test_12_changed_request(self):
  self.sign();self.req.write_text('mutated')
  with self.assertRaisesRegex(ValueError,'request_digest_mismatch'):self.verify()
 def test_13_changed_plan(self):
  self.sign();self.plan.write_text('modified')
  with self.assertRaisesRegex(ValueError,'signed_context_mismatch'):self.verify()
 def test_14_changed_report(self):
  self.sign();self.prior.write_text(json.dumps({**self.report,'different':'value'}))
  with self.assertRaisesRegex(ValueError,'signed_context_mismatch'):self.verify()
 def test_15_modified_payload(self):
  self.sign();r=json.loads(self.att.read_text());r['signed_payload']['host_label_operator_supplied']='different';self.att.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'signature_invalid'):self.verify()
 def test_16_modified_signature(self):
  self.sign();r=json.loads(self.att.read_text());r['signature_ed25519_hex']='00'*64;self.att.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'signature_invalid'):self.verify()
 def test_17_other_public_key(self):
  self.sign();A.keygen(self.d/'otherpriv.pem',self.d/'otherpub.pem','a-secure-test-passphrase')
  with self.assertRaisesRegex(ValueError,'untrusted_witness_key'):H.verify(self.w,self.plan,self.req,self.pin,self.att,self.d/'otherpub.pem',self.fp)
 def test_18_wrong_password(self):
  with self.assertRaises(ValueError):H.attest(self.w,self.plan,self.req,self.pin,self.priv,'badpassword',self.att,'test','valid observation')
 def test_19_short_label(self):
  with self.assertRaises(ValueError):H.attest(self.w,self.plan,self.req,self.pin,self.priv,'a-secure-test-passphrase',self.att,'x','valid observation')
 def test_20_short_observation(self):
  with self.assertRaises(ValueError):H.attest(self.w,self.plan,self.req,self.pin,self.priv,'a-secure-test-passphrase',self.att,'test','x')
 def test_21_no_overwrite_signed(self):
  self.sign()
  with self.assertRaises(ValueError):self.sign()
 def test_22_no_overwrite_report(self):
  self.sign();self.verify(output=self.out)
  with self.assertRaises(ValueError):self.verify(output=self.out)
 def test_23_no_attestation_in_workspace(self):
  with self.assertRaisesRegex(ValueError,'output_overlaps_protected_media'):H.attest(self.w,self.plan,self.req,self.pin,self.priv,'a-secure-test-passphrase',self.w/'bad.json','test','valid observation')
 def test_24_report_tamper(self):
  self.sign();self.verify(output=self.out);r=json.loads(self.out.read_text());r['dr_ready']=True;self.out.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'phase103_report_changed'):H.verify_report(self.out,self.w,self.plan,self.req,self.pin,self.att,self.pub,self.fp)
 def test_25_self_report_has_no_secrets(self):
  self.sign();r=self.verify();self.assertNotIn('private',json.dumps(r).lower());self.assertNotIn('passphrase',json.dumps(r).lower())
 def test_26_source_report_unchanged(self):
  old=self.prior.read_bytes();self.sign();self.verify();self.assertEqual(old,self.prior.read_bytes())
 def test_27_cli_validate(self):
  p=subprocess.run([sys.executable,'scripts/run-phase103-host-attestation.py','validate'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_DOCKER',p.stdout)
 def test_28_cli_rehearse(self):
  p=subprocess.run([sys.executable,'scripts/run-phase103-host-attestation.py','rehearse'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_MUTATION',p.stdout)
 def test_29_cli_ack(self):
  p=subprocess.run([sys.executable,'scripts/run-phase103-host-attestation.py','attest','--workspace',str(self.w),'--plan',str(self.plan),'--request',str(self.req),'--trusted-request-sha256',self.pin,'--private-key',str(self.priv),'--output',str(self.att),'--host-label','test host','--observation','valid observation'],capture_output=True,text=True)
  self.assertEqual(p.returncode,2);self.assertIn('explicit_acknowledgement_required',p.stdout)
 def test_30_cli_requires_fingerprint(self):
  self.sign();p=subprocess.run([sys.executable,'scripts/run-phase103-host-attestation.py','verify','--workspace',str(self.w),'--plan',str(self.plan),'--request',str(self.req),'--trusted-request-sha256',self.pin,'--attestation',str(self.att),'--public-key',str(self.pub),'--trusted-fingerprint','INVALID','--output',str(self.out)],capture_output=True,text=True)
  self.assertEqual(p.returncode,2);self.assertIn('BLOCKED',p.stdout)
 def test_31_prior_phase_preserved(self):self.assertTrue(pathlib.Path('milestones/phase102/drill.py').is_file())
 def test_32_no_docker_or_delete(self):
  text=pathlib.Path(H.__file__).read_text();self.assertNotIn('subprocess.',text);self.assertNotIn('.unlink(',text)

if __name__=='__main__':unittest.main()
