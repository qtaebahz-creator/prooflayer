import importlib.util
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p39',ROOT/'milestones/phase39/phase39_gate.py')
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
spec2=importlib.util.spec_from_file_location('p39checks',ROOT/'milestones/phase39/rotation_checks.py')
c=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(c)
class TestPhase39(unittest.TestCase):
    def test_pinned_reference(self):
        s='nginx:stable-alpine@sha256:'+'1'*64
        self.assertEqual(g.check_base_ref(s),s)
    def test_refuses_mutable_tag(self):
        with self.assertRaises(ValueError):g.check_base_ref('nginx:stable-alpine')
    def test_refuses_unknown_scan(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'X','Severity':'UNKNOWN'}]}]})
    def test_refuses_high(self):
        with self.assertRaises(ValueError):g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'X','Severity':'HIGH'}]}]})
    def test_accepts_medium_but_records(self):
        self.assertEqual(g.evaluate_report({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'X','Severity':'MEDIUM'}]}]}),[{'id':'X','severity':'MEDIUM'}])
    def test_distinct_cert_required(self):
        with self.assertRaises(ValueError):c.assert_changed('a'*64,'a'*64)
    def test_distinct_cert_pass(self):
        c.assert_changed('a'*64,'b'*64)
    def test_rollback_fingerprint_mismatch(self):
        with self.assertRaises(ValueError):c.assert_restored('a'*64,'b'*64)
    def test_rollback_fingerprint_match(self):
        c.assert_restored('a'*64,'a'*64)
    def test_nginx_config_no_session_tickets(self):
        s=(ROOT/'milestones/phase39/nginx.conf').read_text()
        self.assertIn('ssl_session_tickets off;',s)
        self.assertIn('ssl_certificate_key /etc/caddy/certs/key.pem;',s)
    def test_gate_requires_rotation_evidence(self):
        s=(ROOT/'milestones/phase39/phase39_gate.py').read_text()
        self.assertIn('PASS PHASE39_CERT_ROLLBACK_AND_LOG_REDACTION',s)
        self.assertIn("'production':'BLOCKED'",s)
    def test_runner_uses_true_image(self):
        s=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('image: prooflayer-phase39-nginx:test',s)
        self.assertIn('Phase39 image unchanged through rotation',s)
    def test_runner_tls_peer_fingerprint(self):
        s=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('tls.getpeercert(binary_form=True)',s)
    def test_runner_checks_old_trust(self):
        s=(ROOT/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('PHASE39_OLD_TRUST_REJECTS_NEW_CERT',s)
