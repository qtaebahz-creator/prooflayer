import json,pathlib,subprocess,sys,unittest
from milestones.phase106 import remediation as R
from milestones.phase92 import restore as P
from tests import test_phase105_audit as F

class Phase106Tests(unittest.TestCase):
 def setUp(self):
  F.Phase105Tests.setUp(self)
  self.register=self.d/'phase106-register.json'
  self.support=self.d/'independent-host-attestation-example.txt'
  self.support.write_text('DRAFT evidence only; no independent witness.\n')
 def ready(self):return F.Phase105Tests.ready(self)
 def args(self):return F.Phase105Tests.args(self)
 def prepared(self):
  self.ready()
  F.A.assess(**self.args(),output=self.audit)
  return dict(phase105_report=self.audit,trusted_audit_sha256=P.digest(self.audit),**self.args())
 def test_01_status(self):self.assertEqual(R.policy()['production'],'BLOCKED')
 def test_02_gates(self):self.assertEqual(len(R.REQUIREMENTS),8)
 def test_03_assess(self):
  a=self.prepared();self.assertEqual(R.assess(**a)['status'],R.STATUS)
 def test_04_no_promotion(self):
  a=self.prepared();self.assertEqual(R.assess(**a)['gates_externally_proven'],0)
 def test_05_sources(self):
  a=self.prepared();r=R.assess(**a);self.assertEqual(r['source_phase105_sha256'],P.digest(self.audit))
 def test_06_missing_evidence(self):
  a=self.prepared();self.assertEqual(R.assess(**a)['files_submitted'],0)
 def test_07_submitted_unverified(self):
  a=self.prepared();r=R.assess(**a,evidence={'independent_physical_host_identity':self.support})
  self.assertEqual(r['submitted_evidence']['independent_physical_host_identity']['status'],'SUBMITTED_UNVERIFIED')
  self.assertEqual(r['independent_host'],'NOT_PROVEN')
 def test_08_report_roundtrip(self):
  a=self.prepared();R.assess(**a,output=self.register);self.assertEqual(R.verify_report(self.register,**a)['status'],R.REVERIFY)
 def test_09_modified_report(self):
  a=self.prepared();R.assess(**a,output=self.register);data=P.load(self.register);data['production']='READY';self.register.write_text(json.dumps(data))
  with self.assertRaises(ValueError):R.verify_report(self.register,**a)
 def test_10_changed_support(self):
  a=self.prepared();a['evidence']={'independent_physical_host_identity':self.support};R.assess(**a,output=self.register)
  self.support.write_text('changed evidence')
  with self.assertRaises(ValueError):R.verify_report(self.register,**a)
 def test_11_changed_baseline(self):
  a=self.prepared();self.audit.write_text('{}')
  with self.assertRaises((ValueError,KeyError)):R.assess(**a)
 def test_12_wrong_pin(self):
  a=self.prepared();a['trusted_audit_sha256']='0'*64
  with self.assertRaises(ValueError):R.assess(**a)
 def test_13_missing_pin(self):
  a=self.prepared();a['trusted_audit_sha256']='placeholder'
  with self.assertRaises(ValueError):R.assess(**a)
 def test_14_missing_source(self):
  a=self.prepared();a['original_report']=self.d/'absent.json'
  with self.assertRaises((OSError,ValueError)):R.assess(**a)
 def test_15_unknown_gate(self):
  a=self.prepared()
  with self.assertRaises(ValueError):R.assess(**a,evidence={'imaginary_gate':self.support})
 def test_16_symlink(self):
  a=self.prepared();link=self.d/'link.txt'
  try:link.symlink_to(self.support)
  except (OSError,NotImplementedError):self.skipTest('symlink unavailable')
  with self.assertRaises(ValueError):R.assess(**a,evidence={'encrypted_snapshot_storage':link})
 def test_17_reject_empty(self):
  a=self.prepared();path=self.d/'empty';path.write_text('')
  with self.assertRaises(ValueError):R.assess(**a,evidence={'encrypted_snapshot_storage':path})
 def test_18_secret_absent(self):
  a=self.prepared();s=json.dumps(R.assess(**a,evidence={'encrypted_snapshot_storage':self.support}))
  self.assertNotIn('DRAFT evidence only',s)
 def test_19_no_overwrite(self):
  a=self.prepared();R.assess(**a,output=self.register)
  with self.assertRaises(ValueError):R.assess(**a,output=self.register)
 def test_20_workspace_rejected(self):
  a=self.prepared()
  with self.assertRaises(ValueError):R.assess(**a,output=self.old/'should-not-write.json')
 def test_21_input_equals_output(self):
  a=self.prepared()
  with self.assertRaises(ValueError):R.assess(**a,evidence={'encrypted_snapshot_storage':self.support},output=self.support)
 def test_22_policy_is_readonly(self):
  t=pathlib.Path(R.__file__).read_text();self.assertNotIn('docker run',t);self.assertNotIn('subprocess.',t)
 def test_23_validate_cli(self):
  r=subprocess.run([sys.executable,'scripts/run-phase106-remediation.py','validate'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_DOCKER',r.stdout)
 def test_24_rehearse_cli(self):
  r=subprocess.run([sys.executable,'scripts/run-phase106-remediation.py','rehearse'],capture_output=True,text=True)
  self.assertEqual(r.returncode,0);self.assertIn('NO_MUTATION',r.stdout)
 def test_25_inherited_code(self):self.assertTrue(pathlib.Path('milestones/phase105/consolidation.py').is_file())
 def test_26_snapshot_is_not_mutated(self):
  a=self.prepared();before=P.digest(a['request']);R.assess(**a);self.assertEqual(P.digest(a['request']),before)
 def test_27_submitted_all_remain_unproven(self):
  a=self.prepared();e={gate:self.support for gate in R.REQUIREMENTS};r=R.assess(**a,evidence=e)
  self.assertEqual(r['files_submitted'],8);self.assertEqual(r['gates_externally_proven'],0)
 def test_28_bad_seal(self):
  a=self.prepared();d=P.load(self.audit);d['seal_sha256']='0'*64;self.audit.write_text(json.dumps(d));a['trusted_audit_sha256']=P.digest(self.audit)
  with self.assertRaises(ValueError):R.assess(**a)
