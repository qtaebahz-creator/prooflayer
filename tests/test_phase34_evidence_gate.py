import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from datetime import datetime, timezone, timedelta

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase34_evidence_gate',ROOT/'scripts/phase34_evidence_gate.py')
gate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

# These tests exercise the gate against real, host-generated Trivy evidence. That evidence is
# deliberately not committed (see .gitignore), so a fresh clone skips them instead of failing.
# When the evidence is present, every test runs unchanged.
PHASE33_EVIDENCE=ROOT/'milestones/phase33/local-reports'
EVIDENCE_FILES=('phase33-decision.json','backend-trivy.json','proxy-trivy.json','postgres-trivy.json')
EVIDENCE_PRESENT=all((PHASE33_EVIDENCE/name).is_file() for name in EVIDENCE_FILES)
SKIP_REASON=('Phase 33 Trivy evidence not found in milestones/phase33/local-reports/ (generated on the operator host '
             'with Docker and Trivy: python scripts/phase33_security_gate.py --ack-local-scan)')

@unittest.skipUnless(EVIDENCE_PRESENT, SKIP_REASON)
class Phase34EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/'milestones/phase32').mkdir()
        (self.root/'milestones/phase33/local-reports').mkdir(parents=True)
        shutil.copy(ROOT/'milestones/phase32/Caddyfile',self.root/'milestones/phase32/Caddyfile')
        shutil.copy(ROOT/'milestones/phase32/compose.phase32.yml',self.root/'milestones/phase32/compose.phase32.yml')
        for f in (ROOT/'milestones/phase33/local-reports').glob('*.json'):
            shutil.copy(f,self.root/'milestones/phase33/local-reports'/f.name)
        self.ev=self.root/'milestones/phase33/local-reports'
        self.now=datetime.now(timezone.utc)
        self.update_decision()

    def update_decision(self):
        p=self.ev/'phase33-decision.json'
        d=json.loads(p.read_text())
        d['generated_utc']=self.now.isoformat()
        p.write_text(json.dumps(d))

    def test_historical_evidence_can_be_revalidated_when_refreshed(self):
        result=gate.evaluate(self.root,self.ev,now=self.now)
        self.assertEqual(result['disposable_evidence_gate'],'PASS',result['blocking_reasons'])
        self.assertEqual(result['production_gate'],'BLOCKED')
        self.assertEqual(result['reachability_assessment'],'UNDETERMINED_STATIC_ONLY')

    def test_old_evidence_rejected(self):
        result=gate.evaluate(self.root,self.ev,now=self.now+timedelta(hours=25))
        self.assertEqual(result['disposable_evidence_gate'],'BLOCKED')

    def test_future_timestamp_rejected(self):
        result=gate.evaluate(self.root,self.ev,now=self.now-timedelta(minutes=2))
        self.assertEqual(result['disposable_evidence_gate'],'BLOCKED')

    def test_no_critical_risk_allowed(self):
        p=self.ev/'proxy-trivy.json';d=json.loads(p.read_text())
        for entry in d['Results']:
            if entry.get('Vulnerabilities'):
                entry['Vulnerabilities'][0]['Severity']='CRITICAL';break
        p.write_text(json.dumps(d))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_counts_must_match_raw_trivy(self):
        p=self.ev/'phase33-decision.json';d=json.loads(p.read_text())
        d['images']['proxy']['counts']['MEDIUM']=0;p.write_text(json.dumps(d))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_image_identity_must_be_present(self):
        p=self.ev/'phase33-decision.json';d=json.loads(p.read_text())
        d['images']['proxy']['local_image_id']='not-a-digest';p.write_text(json.dumps(d))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_wrong_caddy_cve_rejected(self):
        p=self.ev/'phase33-decision.json';d=json.loads(p.read_text())
        d['images']['proxy']['findings'][0]['id']='CVE-FAKE';p.write_text(json.dumps(d))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_host_binding_not_loopback_is_rejected(self):
        p=self.root/'milestones/phase32/compose.phase32.yml';p.write_text(p.read_text().replace('127.0.0.1:18443:8443','0.0.0.0:18443:8443'))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_pg_tmpfs_required(self):
        p=self.root/'milestones/phase32/compose.phase32.yml';p.write_text(p.read_text().replace('- /var/lib/postgresql/data','- /tmp/elsewhere'))
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_missing_trivy_is_blocked(self):
        (self.ev/'proxy-trivy.json').unlink()
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_malformed_trivy_is_blocked(self):
        (self.ev/'backend-trivy.json').write_text('{broken')
        self.assertEqual(gate.evaluate(self.root,self.ev,now=self.now)['disposable_evidence_gate'],'BLOCKED')

    def test_no_production_approval_even_on_pass(self):
        d=gate.evaluate(self.root,self.ev,now=self.now)
        self.assertIs(d['production_ready'],False)
        self.assertEqual(d['production_gate'],'BLOCKED')

if __name__=='__main__':unittest.main()
