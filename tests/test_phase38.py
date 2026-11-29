import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase38gate',ROOT/'milestones/phase38/phase38_gate.py')
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
class TestPhase38(unittest.TestCase):
    def test_base_ref_accepted(self):
        s='nginx:stable-alpine@sha256:'+'a'*64
        self.assertEqual(g.check_base_ref(s),s)
    def test_missing_digest_rejected(self):
        for x in ('nginx:stable-alpine','nginx:latest','nginx:stable-alpine@sha256:abc','nginx@sha256:'+'a'*64,''):
            with self.subTest(x=x),self.assertRaises(ValueError):g.check_base_ref(x)
    def test_critical_rejected(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'CRITICAL'}]}]})
    def test_high_rejected(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'HIGH'}]}]})
    def test_unknown_rejected(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'UNKNOWN'}]}]})
    def test_medium_recorded(self):
        self.assertEqual(g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-2026-4738','Severity':'MEDIUM'}]}]}),[{'id':'CVE-2026-4738','severity':'MEDIUM'}])
    def test_empty_report_rejected(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[]})
    def test_malformed_report_rejected(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':'bad'}]})
    def test_dockerfile_needs_build_arg(self):
        txt=(ROOT/'milestones/phase38/Dockerfile.nginx-candidate').read_text()
        self.assertIn('FROM ${NGINX_BASE_REF}',txt)
        self.assertIn('org.prooflayer.phase38.base-ref',txt)
    def test_live_reload_and_token_check(self):
        s=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('PASS PHASE38_PROXY_RELOAD_AND_LOG_REDACTION',s)
        self.assertIn("'nginx','-s','reload'",s)
        self.assertIn("'logs','--no-color','--tail','500','proxy'",s)
    def test_runtime_uses_phase38_image(self):
        s=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('image: prooflayer-phase38-nginx:test',s)
        self.assertIn('Phase38 candidate identity mismatch',s)
    def test_production_blocked(self):
        s=(ROOT/'milestones/phase38/phase38_gate.py').read_text()
        self.assertIn("'production':'BLOCKED'",s)
