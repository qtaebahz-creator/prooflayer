"""Focused final-release policy and report checks; no Docker, no real recovery."""
import json,pathlib,tempfile,unittest
from unittest.mock import patch
from milestones.phase112 import audit as A
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Phase112Tests(unittest.TestCase):
    def test_01_basic_audit(self):
        d=A.audit(ROOT);self.assertEqual(d['production_decision'],'BLOCKED')
    def test_02_no_ready(self):self.assertFalse(A.audit(ROOT)['ready_for_production'])
    def test_03_thirteen_gates(self):self.assertEqual(A.audit(ROOT)['gate_count'],13)
    def test_04_gate_status(self):self.assertEqual(set(A.audit(ROOT)['production_evidence_gates'].values()),{'NOT_PROVEN'})
    def test_05_no_runtime(self):self.assertEqual(A.audit(ROOT)['actual_runtime_e2e'],'NOT_PROVEN')
    def test_06_no_ha(self):self.assertEqual(A.audit(ROOT)['independent_hosts_and_fencing'],'NOT_PROVEN')
    def test_07_no_rpo(self):self.assertEqual(A.audit(ROOT)['production_rto_rpo'],'NOT_PROVEN')
    def test_08_source_hashes(self):self.assertEqual(len(A.source_manifest(ROOT)),len(A.REQUIRED_FILES))
    def test_09_make_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'release.json';A.create_report(ROOT,p)
            self.assertEqual(A.verify_report(ROOT,p)['production_decision'],'BLOCKED')
    def test_10_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'release.json';p.write_text('untouched')
            with self.assertRaises(ValueError):A.create_report(ROOT,p)
            self.assertEqual(p.read_text(),'untouched')
    def test_11_detect_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'release.json';A.create_report(ROOT,p)
            d=json.loads(p.read_text());d['production_decision']='READY';p.write_text(json.dumps(d))
            with self.assertRaises(ValueError):A.verify_report(ROOT,p)
    def test_12_reseal_cannot_promote(self):
        from milestones.phase95 import offhost
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'release.json';A.create_report(ROOT,p)
            d=json.loads(p.read_text());d['production_decision']='READY';d['seal_sha256']=offhost.seal(d);p.write_text(json.dumps(d))
            with self.assertRaises(ValueError):A.verify_report(ROOT,p)
    def test_13_missing_acceptance_report(self):
        with self.assertRaises((FileNotFoundError,ValueError)):
            A.audit(ROOT,ROOT/'not_a_report_phase111.json')
    def test_14_source_root_invalid(self):
        with self.assertRaises((FileNotFoundError,ValueError)):
            A.audit(ROOT/'not_a_directory')
    def test_15_no_report_inside_source(self):
        with self.assertRaises(ValueError):A.create_report(ROOT,ROOT/'phase112-invalid-report.json')
    def test_16_scope(self):self.assertEqual(A.audit(ROOT)['audit_scope'],'OFFLINE_FINAL_SOURCE_AND_POLICY_AUDIT_ONLY')
    def test_17_source_fingerprinting(self):
        x=A.source_manifest(ROOT);self.assertEqual(x['milestones/phase111/acceptance.py'],__import__('hashlib').sha256((ROOT/'milestones/phase111/acceptance.py').read_bytes()).hexdigest())
    def test_18_prior_report_optional_not_invented(self):
        self.assertEqual(A.audit(ROOT)['prior_acceptance_report'],'NOT_SUPPLIED')
    def test_19_cli_validate(self):
        import subprocess,sys
        p=subprocess.run([sys.executable,'-B',str(ROOT/'scripts/run-phase112-release.py'),'validate'],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertIn('PRODUCTION_DECISION: BLOCKED',p.stdout)
    def test_20_existing_report_source_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'release.json';A.create_report(ROOT,p)
            with patch.object(A,'source_manifest',return_value={'malicious':'changed'}):
                with self.assertRaises(ValueError):A.verify_report(ROOT,p)
if __name__=='__main__':unittest.main()
