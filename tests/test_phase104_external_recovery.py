import json,pathlib,subprocess,sys,tempfile,unittest
from unittest import mock
from milestones.phase104 import external_recovery as E
from milestones.phase98 import attestation as A
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O

class Phase104Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  d=pathlib.Path(self.temp.name);self.d=d
  self.old=d/'original';self.old.mkdir();self.new=d/'second';self.new.mkdir()
  self.request=d/'phase100.json';self.request.write_text('request')
  self.pin=P.digest(self.request)
  self.plan=d/'plan.json';self.plan.write_text('plan')
  self.old_report=self.old/'phase102-host-drill-evidence.json'
  self.second_report=self.new/'phase102-host-drill-evidence.json'
  self.origin={'snapshot_sha256':'a'*64,'source_cluster_id':123,'restored_cluster_id':456,'restored_test_value_sha256':'b'*64,
               'restore_to_verified_key_seconds':4.2,'local_preflight_plus_restore_and_verification_seconds':4.4}
  self.old_report.write_text(json.dumps(self.origin))
  self.second={**self.origin,'restored_cluster_id':789,'restore_to_verified_key_seconds':6.5}
  self.second_report.write_text(json.dumps(self.second))
  self.original_att=d/'original-att.json';self.original_att.write_text('{}')
  self.original_public=d/'old.pem';self.original_public.write_text('old')
  self.original_verify=d/'old-verification.json';self.original_verify.write_text('{}')
  self.old_fp='1'*64
  self.prv=d/'second-private.pem';self.pub=d/'second-public.pem';self.fp=A.keygen(self.prv,self.pub,'correct-long-passphrase')
  self.challenge=d/'challenge.json';self.receipt=d/'receipt.json';self.report=d/'report.json'
  p1=mock.patch.object(E.H,'verify_report',return_value={'status':'OK'});p1.start();self.addCleanup(p1.stop)
  p2=mock.patch.object(E.D,'verify_report',return_value={'status':'OK'});p2.start();self.addCleanup(p2.stop)
  p3=mock.patch.object(E.D,'plan_verify',return_value={'snapshot_sha256':'a'*64});p3.start();self.addCleanup(p3.stop)
 def prepare(self):return E.prepare(self.old,self.plan,self.request,self.pin,self.original_att,self.original_public,self.old_fp,self.original_verify,self.challenge)
 def sign(self):return E.sign(self.challenge,self.plan,self.request,self.pin,self.new,self.prv,'correct-long-passphrase',self.receipt,'second PC','operator reports second physical host')
 def verify(self,fp=None,output=None):return E.verify(self.challenge,self.plan,self.request,self.pin,self.new,self.receipt,self.pub,self.fp if fp is None else fp,output=output)
 def ready(self):self.prepare();self.sign()
 def test_01_policy(self):self.assertEqual(E.policy()['production'],'BLOCKED')
 def test_02_dr(self):self.assertFalse(E.policy()['dr_ready'])
 def test_03_independence(self):self.assertEqual(E.policy()['independent_host'],'NOT_PROVEN')
 def test_04_no_rto(self):self.assertEqual(E.policy()['production_rto'],'NOT_PROVEN')
 def test_05_no_rpo(self):self.assertEqual(E.policy()['production_rpo'],'NOT_PROVEN')
 def test_06_challenge_created(self):self.assertEqual(self.prepare()['schema'],E.CHALLENGE)
 def test_07_challenge_random(self):
  x=self.prepare()['nonce'];self.assertEqual(len(x),64)
  y=self.d/'challenge2.json';E.prepare(self.old,self.plan,self.request,self.pin,self.original_att,self.original_public,self.old_fp,self.original_verify,y)
  self.assertNotEqual(x,P.load(y)['nonce'])
 def test_08_inspect(self):self.prepare();self.assertEqual(E.inspect(self.challenge,self.request,self.pin,self.plan)['snapshot_sha256'],'a'*64)
 def test_09_bad_request_pin(self):
  with self.assertRaisesRegex(ValueError,'out_of_band_sha256'):E.prepare(self.old,self.plan,self.request,'INVALID',self.original_att,self.original_public,self.old_fp,self.original_verify,self.challenge)
 def test_10_request_changed(self):
  self.prepare();self.request.write_text('changed')
  with self.assertRaisesRegex(ValueError,'pinned_file_digest_mismatch'):E.inspect(self.challenge,self.request,self.pin,self.plan)
 def test_11_plan_changed(self):
  self.prepare();self.plan.write_text('changed')
  with self.assertRaisesRegex(ValueError,'challenge_context_mismatch'):E.inspect(self.challenge,self.request,self.pin,self.plan)
 def test_12_challenge_tamper(self):
  self.prepare();r=P.load(self.challenge);r['nonce']='0'*64;self.challenge.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'challenge_invalid'):E.inspect(self.challenge,self.request,self.pin,self.plan)
 def test_13_signed_recovery(self):self.ready();self.assertTrue(self.verify()['signature_validated'])
 def test_14_context_report(self):self.ready();r=self.verify();self.assertEqual(r['second_restored_cluster_id'],789)
 def test_15_no_host_attested(self):self.ready();self.assertEqual(self.verify()['independent_host'],'NOT_PROVEN')
 def test_16_no_overwrite_challenge(self):
  self.prepare()
  with self.assertRaises(ValueError):self.prepare()
 def test_17_no_overwrite_receipt(self):
  self.ready()
  with self.assertRaises(ValueError):self.sign()
 def test_18_bad_observer_pin(self):
  self.ready()
  with self.assertRaisesRegex(ValueError,'untrusted_second_witness_key'):self.verify(fp='0'*64)
 def test_19_wrong_observer_pin_format(self):
  self.ready()
  with self.assertRaisesRegex(ValueError,'out_of_band_fingerprint_required'):self.verify(fp='bad')
 def test_20_signature_mutated(self):
  self.ready();obj=P.load(self.receipt);obj['signature_ed25519_hex']='00'*64;self.receipt.write_text(json.dumps(obj))
  with self.assertRaisesRegex(ValueError,'second_signature_invalid'):self.verify()
 def test_21_payload_mutated(self):
  self.ready();obj=P.load(self.receipt);obj['signed_payload']['second_restore_seconds']=999;self.receipt.write_text(json.dumps(obj))
  with self.assertRaisesRegex(ValueError,'second_signature_invalid'):self.verify()
 def test_22_new_recovery_modified(self):
  self.ready();r=P.load(self.second_report);r['restored_cluster_id']=999;self.second_report.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'signed_second_context_invalid'):self.verify()
 def test_23_same_cluster_as_original(self):
  self.prepare();r=P.load(self.second_report);r['restored_cluster_id']=456;self.second_report.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'second_recovery_context_mismatch'):self.sign()
 def test_24_same_cluster_as_source(self):
  self.prepare();r=P.load(self.second_report);r['restored_cluster_id']=123;self.second_report.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'second_recovery_context_mismatch'):self.sign()
 def test_25_distinct_key(self):
  self.prepare();c=P.load(self.challenge);c['original_witness_fingerprint_sha256']=self.fp;c['seal_sha256']=O.seal(c);self.challenge.write_text(json.dumps(c))
  with self.assertRaisesRegex(ValueError,'distinct_witness_key_required'):self.sign()
 def test_26_bad_password(self):
  self.prepare()
  with self.assertRaises(ValueError):E.sign(self.challenge,self.plan,self.request,self.pin,self.new,self.prv,'wrong password',self.receipt,'other PC','separate observation')
 def test_27_output_protected(self):
  self.prepare()
  with self.assertRaises(ValueError):E.sign(self.challenge,self.plan,self.request,self.pin,self.new,self.prv,'correct-long-passphrase',self.new/'bad.json','other PC','separate observation')
 def test_28_report_roundtrip(self):
  self.ready();self.verify(output=self.report)
  self.assertIn('REVERIFIED',E.verify_report(self.report,self.challenge,self.plan,self.request,self.pin,self.new,self.receipt,self.pub,self.fp)['status'])
 def test_29_tampered_report(self):
  self.ready();self.verify(output=self.report);r=P.load(self.report);r['dr_ready']=True;self.report.write_text(json.dumps(r))
  with self.assertRaisesRegex(ValueError,'phase104_report_changed'):E.verify_report(self.report,self.challenge,self.plan,self.request,self.pin,self.new,self.receipt,self.pub,self.fp)
 def test_30_no_source_change(self):
  old=self.old_report.read_bytes();self.ready();self.verify();self.assertEqual(self.old_report.read_bytes(),old)
 def test_31_no_private_key_in_receipt(self):
  self.ready();self.assertNotIn('correct-long-passphrase',self.receipt.read_text());self.assertNotIn('PRIVATE KEY',self.receipt.read_text())
 def test_32_no_docker_calls(self):
  code=pathlib.Path(E.__file__).read_text();self.assertNotIn('subprocess.',code);self.assertNotIn('docker run',code)
 def test_33_cli_validate(self):
  r=subprocess.run([sys.executable,'scripts/run-phase104-external-recovery.py','validate'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_DOCKER',r.stdout)
 def test_34_cli_rehearse(self):
  r=subprocess.run([sys.executable,'scripts/run-phase104-external-recovery.py','rehearse'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_MUTATION',r.stdout)
 def test_35_cli_requires_ack(self):
  self.prepare()
  r=subprocess.run([sys.executable,'scripts/run-phase104-external-recovery.py','sign','--challenge',str(self.challenge),'--plan',str(self.plan),'--request',str(self.request),'--trusted-request-sha256',self.pin,'--workspace',str(self.new),'--trusted-challenge-sha256',P.digest(self.challenge),'--private-key',str(self.prv),'--output',str(self.receipt),'--observer-label','new PC','--observation','the new host'],capture_output=True,text=True)
  self.assertEqual(r.returncode,2);self.assertIn('explicit_recovery_ack_required',r.stdout)
 def test_35b_cli_requires_challenge_pin(self):
  self.prepare()
  r=subprocess.run([sys.executable,'scripts/run-phase104-external-recovery.py','inspect','--challenge',str(self.challenge),'--plan',str(self.plan),'--request',str(self.request),'--trusted-request-sha256',self.pin],capture_output=True,text=True)
  self.assertNotEqual(r.returncode,0)
 def test_36_original_path_preserved(self):self.assertTrue(pathlib.Path('milestones/phase103/host_attestation.py').is_file())
 def test_37_report_seal(self):self.ready();r=self.verify();self.assertEqual(r['seal_sha256'],O.seal(r))
 def test_38_second_media_optional(self):self.ready();self.assertEqual(self.verify()['snapshot_sha256'],'a'*64)
 def test_39_empty_observation(self):
  self.prepare()
  with self.assertRaisesRegex(ValueError,'observer_observation_required'):E.sign(self.challenge,self.plan,self.request,self.pin,self.new,self.prv,'correct-long-passphrase',self.receipt,'new PC','x')
 def test_40_replay_other_challenge(self):
  self.ready();new=self.d/'newchallenge.json';E.prepare(self.old,self.plan,self.request,self.pin,self.original_att,self.original_public,self.old_fp,self.original_verify,new)
  with self.assertRaisesRegex(ValueError,'signed_second_context_invalid'):E.verify(new,self.plan,self.request,self.pin,self.new,self.receipt,self.pub,self.fp)

if __name__=='__main__':unittest.main()
