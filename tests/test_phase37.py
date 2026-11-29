import importlib.util
from pathlib import Path
import unittest
R=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('phase37_gate',R/'milestones/phase37/phase37_gate.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
class TestPhase37(unittest.TestCase):
    def conf(self):return (R/'milestones/phase37/nginx.conf').read_text()
    def test_config_guard_pass(self):self.assertTrue(m.validate_conf(self.conf()))
    def test_reject_spoofed_forwarded_chain(self):
        with self.assertRaises(ValueError):m.validate_conf(self.conf()+'\n$proxy_add_x_forwarded_for')
    def test_reject_weak_tls(self):
        with self.assertRaises(ValueError):m.validate_conf(self.conf().replace('TLSv1.2 TLSv1.3','TLSv1.0'))
    def test_reject_missing_static_host(self):
        with self.assertRaises(ValueError):m.validate_conf(self.conf().replace('Host localhost:18443','Host $http_host'))
    def test_missing_trivy(self):
        with self.assertRaises(ValueError):m.evaluate_report({})
    def test_empty_results(self):
        with self.assertRaises(ValueError):m.evaluate_report({'Results':[]})
    def test_reject_high(self):
        with self.assertRaises(RuntimeError):m.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-1','Severity':'HIGH'}]}]})
    def test_reject_critical(self):
        with self.assertRaises(RuntimeError):m.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-2','Severity':'CRITICAL'}]}]})
    def test_reject_unknown(self):
        with self.assertRaises(RuntimeError):m.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-3','Severity':'UNKNOWN'}]}]})
    def test_medium_requires_record(self):
        f=m.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-2026-4738','Severity':'MEDIUM'}]}]})
        self.assertEqual(f,[{'id':'CVE-2026-4738','severity':'MEDIUM'}])
    def test_malformed_vulnerability(self):
        with self.assertRaises(ValueError):m.evaluate_report({'Results':[{'Vulnerabilities':[{'Severity':'LOW'}]}]})
    def test_runner_verifies_actual_image(self):
        c=(R/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('PASS NGINX_ACTUAL_RUNTIME_IMAGE',c)
        self.assertIn('prooflayer-phase37-nginx:test',c)
        self.assertIn('docker',c)
    def test_runner_verifies_live_config(self):
        c=(R/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('PASS PHASE37_ACTIVE_NGINX_CONFIGURATION',c)
        self.assertIn("'nginx', '-T'",c)
    def test_dockerfile_uses_phase37_config(self):
        self.assertIn('COPY milestones/phase37/nginx.conf', (R/'milestones/phase37/Dockerfile.nginx-candidate').read_text())
    def test_production_blocked(self):
        self.assertIn("'production':'BLOCKED'",(R/'milestones/phase37/phase37_gate.py').read_text())
    def test_source_immutable_composes_only_image(self):
        c=(R/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn("image: prooflayer-phase37-nginx:test",c)
        self.assertIn("guard_compose(COMPOSE.read_text",c)
    def test_fail_closed_without_acks(self):
        with self.assertRaises(SystemExit):m.main([])
