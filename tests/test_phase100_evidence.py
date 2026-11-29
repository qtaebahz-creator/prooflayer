"""Offline synthetic Phase100 checks; no real Docker, USB, network or off-host proof."""
import json,pathlib,subprocess,sys,tempfile,unittest
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase98 import attestation as A
from milestones.phase99 import enrollment as E
from milestones.phase100 import evidence as V
from test_phase99_enrollment import ready
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase100-evidence.py'
def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,capture_output=True,text=True)
def fixture(p):
 m,c,r,pub,signed,reg,pin,r98=ready(p)
 r99=p/'phase99-report.json';E.assess(m,c,r,signed,pub,reg,pin,r98,output=r99)
 request=p/'phase100-request.json';V.prepare(r99,m,c,r,signed,pub,reg,pin,request,r98)
 A.keygen(p/'observer-key.pem',p/'observer-public.pem','observersafe-password123')
 fp=A.public_fingerprint((p/'observer-public.pem').read_bytes())
 observation=p/'phase100-observation.json'
 V.observe(m,request,p/'observer-key.pem','observersafe-password123',observation,'external witness simulation',
           'same fixture host, not independently verified','locally generated evidence, not independent')
 inputs=(r99,m,c,r,signed,pub,reg,pin,request,observation,p/'observer-public.pem',fp)
 return inputs,r98,p
class Phase100Tests(unittest.TestCase):
 def exercise(self,fn):
  with tempfile.TemporaryDirectory() as d:
   inp,r98,p=fixture(pathlib.Path(d));fn(inp,r98,p)
 def test_01_valid_assess(self):self.exercise(lambda i,r,p:self.assertEqual(V.assess(*i,phase98_report=r)['status'],V.STATUS))
 def test_02_no_production(self):self.exercise(lambda i,r,p:self.assertEqual(V.assess(*i,phase98_report=r)['production'],'BLOCKED'))
 def test_03_no_independence(self):self.exercise(lambda i,r,p:self.assertEqual(V.assess(*i,phase98_report=r)['independent_host'],'NOT_PROVEN'))
 def test_04_no_encryption_claim(self):self.exercise(lambda i,r,p:self.assertEqual(V.assess(*i,phase98_report=r)['encryption_at_rest'],'NOT_PROVEN'))
 def test_05_no_rto_proven(self):self.exercise(lambda i,r,p:self.assertEqual(V.assess(*i,phase98_report=r)['rto'],'NOT_PROVEN'))
 def test_06_gates(self):self.exercise(lambda i,r,p:self.assertEqual(len(V.assess(*i,phase98_report=r)['gates']),11))
 def test_07_request_nonce(self):self.exercise(lambda i,r,p:self.assertEqual(len(V._request(i[8])['request_nonce']),64))
 def test_08_request_tampered(self):
  def t(i,r,p):
   q=P.load(i[8]);q['snapshot_sha256']='0'*64;i[8].write_text(json.dumps(q));self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_09_snapshot_modified(self):
  def t(i,r,p):(i[1]/'snapshot.db').write_bytes(b'modified');self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_10_changed_source(self):
  def t(i,r,p):i[0].write_text('{}');self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_11_changed_registry(self):
  def t(i,r,p):i[6].write_text('{}');self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_12_wrong_registry_pin(self):
  def t(i,r,p):self.assertRaises(ValueError,V.assess,*i[:7],'0'*64,*i[8:])
  self.exercise(t)
 def test_13_wrong_observer_pin(self):
  def t(i,r,p):self.assertRaises(ValueError,V.assess,*i[:11],'0'*64)
  self.exercise(t)
 def test_14_invalid_observer_pin(self):
  def t(i,r,p):self.assertRaises(ValueError,V.assess,*i[:11],'replace_with_pin')
  self.exercise(t)
 def test_15_invalid_signature(self):
  def t(i,r,p):
   j=P.load(i[9]);j['signature_ed25519_hex']='0'*128;i[9].write_text(json.dumps(j));self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_16_modified_signed_context(self):
  def t(i,r,p):
   j=P.load(i[9]);j['signed_payload']['host_observation_operator_supplied']='changed';i[9].write_text(json.dumps(j));self.assertRaises(ValueError,V.assess,*i)
  self.exercise(t)
 def test_17_different_observer_key(self):
  def t(i,r,p):
   A.keygen(p/'alternative.pem',p/'alternative-pub.pem','another-password123')
   self.assertRaises(ValueError,V.assess,*i[:10],p/'alternative-pub.pem',i[11])
  self.exercise(t)
 def test_18_replay_different_request(self):
  def t(i,r,p):
   another=p/'another-request.json';V.prepare(*i[:8],another,phase98_report=r)
   self.assertRaises(ValueError,V.assess,*i[:8],another,*i[9:])
  self.exercise(t)
 def test_19_evidence_optional(self):self.exercise(lambda i,r,p:self.assertFalse(V.assess(*i,phase98_report=r)['operator_evidence_claims']['encryption']['submitted']))
 def test_20_evidence_hashes_unproven(self):
  def t(i,r,p):
   evidence=p/'encryption-info.txt';evidence.write_text('test claim, not proof')
   another=p/'another-observation.json'
   V.observe(i[1],i[8],p/'observer-key.pem','observersafe-password123',another,'simulated witness','same host fixture','not separate',encryption_evidence=evidence,rto_seconds=5.0)
   data=V.assess(*i[:9],another,*i[10:],phase98_report=r);self.assertTrue(data['operator_evidence_claims']['encryption']['submitted']);self.assertEqual(data['gates']['encrypted_storage_proof'],'NOT_PROVEN');self.assertEqual(data['rto'],'NOT_PROVEN')
  self.exercise(t)
 def test_21_reject_bad_rto(self):
  def t(i,r,p):self.assertRaises(ValueError,V.observe,i[1],i[8],p/'observer-key.pem','observersafe-password123',p/'bad.json','observer','same host','local',rto_seconds=-1)
  self.exercise(t)
 def test_22_reject_short_label(self):
  def t(i,r,p):self.assertRaises(ValueError,V.observe,i[1],i[8],p/'observer-key.pem','observersafe-password123',p/'bad.json','x','same host','local')
  self.exercise(t)
 def test_23_no_overwrite_request(self):
  def t(i,r,p):self.assertRaises(ValueError,V.prepare,*i[:8],i[8],r)
  self.exercise(t)
 def test_24_no_overwrite_receipt(self):
  def t(i,r,p):self.assertRaises(ValueError,V.observe,i[1],i[8],p/'observer-key.pem','observersafe-password123',i[9],'observer','host','local')
  self.exercise(t)
 def test_25_no_report_in_media(self):
  def t(i,r,p):self.assertRaises(ValueError,V.assess,*i,output=i[1]/'report.json')
  self.exercise(t)
 def test_26_write_and_reverify(self):
  def t(i,r,p):
   out=p/'output.json';V.assess(*i,phase98_report=r,output=out)
   self.assertEqual(V.verify_report(out,*i,phase98_report=r)['production'],'BLOCKED')
  self.exercise(t)
 def test_27_report_tampering(self):
  def t(i,r,p):
   out=p/'output.json';V.assess(*i,phase98_report=r,output=out)
   j=P.load(out);j['production']='READY';out.write_text(json.dumps(j));self.assertRaises(ValueError,V.verify_report,out,*i)
  self.exercise(t)
 def test_28_observer_label_untrusted(self):self.exercise(lambda i,r,p:self.assertNotIn('independence_proven',V.assess(*i,phase98_report=r)))
 def test_29_no_secrets_in_report(self):self.exercise(lambda i,r,p:self.assertNotIn('observersafe-password123',str(V.assess(*i,phase98_report=r))))
 def test_30_no_docker(self):self.exercise(lambda i,r,p:self.assertFalse(V.assess(*i,phase98_report=r)['docker_called']))
 def test_31_no_delete(self):self.exercise(lambda i,r,p:self.assertFalse(V.assess(*i,phase98_report=r)['deletion_performed']))
 def test_32_no_source_mutation(self):
  def t(i,r,p):
   before=P.digest(i[1]/'snapshot.db');V.assess(*i,phase98_report=r);self.assertEqual(before,P.digest(i[1]/'snapshot.db'))
  self.exercise(t)
 def test_33_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
 def test_34_cli_rehearse(self):self.assertEqual(cli('rehearse').returncode,0)
 def test_35_cli_inspect(self):
  def t(i,r,p):self.assertEqual(cli('inspect','--media-directory',i[1],'--request',i[8]).returncode,0)
  self.exercise(t)
 def test_36_cli_observe_ack(self):self.assertNotEqual(cli('observe','--media-directory','a','--request','b','--private-key','c','--output','d','--observer-label','w','--host-observation','x','--custody-observation','y').returncode,0)
 def test_37_cli_prepare(self):
  def t(i,r,p):
   dest=p/'newrequest.json';args=['prepare','--phase99-report',i[0],'--media-directory',i[1],'--challenge',i[2],'--receipt',i[3],'--attestation',i[4],'--public-key',i[5],'--enrollment',i[6],'--trusted-registry-sha256',i[7],'--output',dest]
   args.extend(('--phase98-report',str(r)));result=cli(*args);self.assertEqual(result.returncode,0,result.stderr)
  self.exercise(t)
 def test_38_cli_assess(self):
  def t(i,r,p):
   flags=['phase99-report','media-directory','challenge','receipt','attestation','public-key','enrollment','trusted-registry-sha256','request','observation','observer-public-key','observer-fingerprint']
   args=['assess'];[args.extend(('--'+key,str(value))) for key,value in zip(flags,i)]
   args.extend(('--output',str(p/'cli-report.json')))
   args.extend(('--phase98-report',str(r)));result=cli(*args);self.assertEqual(result.returncode,0,result.stderr)
  self.exercise(t)
 def test_39_cli_verify(self):
  def t(i,r,p):
   out=p/'cli-report.json';V.assess(*i,phase98_report=r,output=out)
   flags=['phase99-report','media-directory','challenge','receipt','attestation','public-key','enrollment','trusted-registry-sha256','request','observation','observer-public-key','observer-fingerprint']
   args=['verify-report'];[args.extend(('--'+key,str(value))) for key,value in zip(flags,i)]
   args.extend(('--report',str(out)))
   args.extend(('--phase98-report',str(r)));result=cli(*args);self.assertEqual(result.returncode,0,result.stderr)
  self.exercise(t)
 def test_40_policy(self):self.assertEqual(V.policy()['production'],'BLOCKED')
