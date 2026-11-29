"""Phase99 regression checks: synthetic fixtures only; no live USB/Docker."""
import json,pathlib,subprocess,sys,tempfile,unittest
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase98 import attestation as A
from milestones.phase99 import enrollment as E
from test_phase98_attestation import fixture
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase99-enrollment.py'
def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,capture_output=True,text=True)
def ready(p):
 m,c,r,priv,pub,signed,fp=fixture(p)
 reg=p/'enrollment.json';pin,_=E.enroll(pub,reg,'lab-witness','Local-only witness rehearsal',True)
 report98=p/'report98.json';A.verify(m,c,r,signed,pub,fp,report98)
 return m,c,r,pub,signed,reg,pin,report98
class Phase99Tests(unittest.TestCase):
 def test_01_enrollment_and_fingerprint(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertTrue(E.verify_enrollment(reg,pub,pin)['public_key_fingerprint_sha256'])
 def test_02_assess_signature(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertTrue(E.assess(m,c,r,s,pub,reg,pin,r98)['cryptographic_signature_validated'])
 def test_03_no_independent_identity(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertEqual(E.assess(m,c,r,s,pub,reg,pin,r98)['independent_witness_identity'],'NOT_PROVEN')
 def test_04_production_blocked(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertEqual(E.assess(m,c,r,s,pub,reg,pin,r98)['production'],'BLOCKED')
 def test_05_untrusted_registry(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,'0'*64,r98)
 def test_06_pin_required(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,'invalid',r98)
 def test_07_registry_tamper(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));j=P.load(reg);j['witness_id_operator_supplied']='hacker';reg.write_text(json.dumps(j));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_08_other_public_key(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);A.keygen(p/'otherpriv',p/'otherpub','longsecretpassword19');self.assertRaises(ValueError,E.assess,m,c,r,s,p/'otherpub',reg,pin,r98)
 def test_09_changed_signature(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));j=P.load(s);j['signature_ed25519_hex']='0'*128;s.write_text(json.dumps(j));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_10_changed_receipt(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));r.write_text('{}');self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_11_changed_snapshot(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));(m/'snapshot.db').write_bytes(b'fake');self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_12_changed_challenge(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));c.write_text('{}');self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_13_changed_prior_report(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));j=P.load(r98);j['signature_validated']=False;r98.write_text(json.dumps(j));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98)
 def test_14_prior_report_optional(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertEqual(E.assess(m,c,r,s,pub,reg,pin)['gates']['phase98_prior_report_consistency'],'NOT_CHECKED')
 def test_15_no_overwrite_enrollment(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertRaises(ValueError,E.enroll,pub,reg,'again','local claim',True)
 def test_16_no_overwrite_report(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);rep=p/'phase99.json';E.assess(m,c,r,s,pub,reg,pin,r98,output=rep);self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98,output=rep)
 def test_17_report_reverify(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);rep=p/'phase99.json';E.assess(m,c,r,s,pub,reg,pin,r98,output=rep);self.assertIn('REVERIFIED',E.verify_report(rep,m,c,r,s,pub,reg,pin,r98)['status'])
 def test_18_report_tamper(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);rep=p/'phase99.json';E.assess(m,c,r,s,pub,reg,pin,r98,output=rep);j=P.load(rep);j['production']='READY';rep.write_text(json.dumps(j));self.assertRaises(ValueError,E.verify_report,rep,m,c,r,s,pub,reg,pin,r98)
 def test_19_no_report_inside_media(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertRaises(ValueError,E.assess,m,c,r,s,pub,reg,pin,r98,output=m/'a.json')
 def test_20_snapshot_unchanged(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));before=P.digest(m/'snapshot.db');E.assess(m,c,r,s,pub,reg,pin,r98);self.assertEqual(before,P.digest(m/'snapshot.db'))
 def test_21_no_private_key_in_report(self):
  with tempfile.TemporaryDirectory() as d:
   m,c,r,pub,s,reg,pin,r98=ready(pathlib.Path(d));self.assertNotIn('verylongpassword16',str(E.assess(m,c,r,s,pub,reg,pin,r98)))
 def test_22_reject_unacknowledged_enrollment(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);self.assertRaises(ValueError,E.enroll,pub,p/'new.json','witness','note')
 def test_23_reject_short_id(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);self.assertRaises(ValueError,E.enroll,pub,p/'new.json','x','note',True)
 def test_24_validate_cli(self):self.assertEqual(cli('validate').returncode,0)
 def test_25_rehearse_cli(self):self.assertEqual(cli('rehearse').returncode,0)
 def test_26_enroll_cli_ack_required(self):self.assertNotEqual(cli('enroll','--public-key','x','--output','y','--witness-id','hello','--verification-note','local').returncode,0)
 def test_27_verify_cli_pin_required(self):self.assertNotEqual(cli('verify-enrollment','--enrollment','x','--public-key','x','--trusted-registry-sha256','none').returncode,0)
 def test_28_assess_cli(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);result=cli('assess','--media-directory',m,'--challenge',c,'--receipt',r,'--attestation',s,'--public-key',pub,'--enrollment',reg,'--trusted-registry-sha256',pin,'--phase98-report',r98,'--output',p/'report.json');self.assertEqual(result.returncode,0,result.stderr)
 def test_29_verify_report_cli(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);m,c,r,pub,s,reg,pin,r98=ready(p);rep=p/'report.json';E.assess(m,c,r,s,pub,reg,pin,r98,output=rep);result=cli('verify-report','--media-directory',m,'--challenge',c,'--receipt',r,'--attestation',s,'--public-key',pub,'--enrollment',reg,'--trusted-registry-sha256',pin,'--phase98-report',r98,'--report',rep);self.assertEqual(result.returncode,0,result.stderr)
 def test_30_policy(self):self.assertEqual(E.policy()['production'],'BLOCKED')
