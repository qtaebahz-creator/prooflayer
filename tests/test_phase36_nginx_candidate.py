import importlib.util
import pathlib
import unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('nginx_gate',ROOT/'scripts/run-phase36-nginx-candidate.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class TestNginxCandidate(unittest.TestCase):
 def test_reject_empty_scan(self):
  with self.assertRaises(ValueError):mod.evaluate_report({'Results':[]})
 def test_reject_critical(self):
  _, ok=mod.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'CRITICAL'}]}]});self.assertFalse(ok)
 def test_reject_high(self):
  _, ok=mod.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-Y','Severity':'HIGH'}]}]});self.assertFalse(ok)
 def test_reject_unknown(self):
  _, ok=mod.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-Z','Severity':'UNKNOWN'}]}]});self.assertFalse(ok)
 def test_allow_medium_with_review(self):
  _, ok=mod.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-Z','Severity':'MEDIUM'}]}]});self.assertTrue(ok)
 def test_reject_unidentified(self):
  with self.assertRaises(ValueError):mod.evaluate_report({'Results':[{'Vulnerabilities':[{'Severity':'LOW'}]}]})
 def test_runtime_uses_nginx_candidate(self):
  code=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
  self.assertIn('prooflayer-phase36-nginx:test',code)
  self.assertIn('phase36-nginx-candidate',code)
 def test_tls_conf(self):
  c=(ROOT/'milestones/phase36-nginx/nginx.conf').read_text()
  self.assertIn('listen 8443 ssl',c)
  self.assertIn('proxy_pass http://backend:8090',c)
  self.assertIn('ssl_certificate /etc/caddy/certs/cert.pem',c)
