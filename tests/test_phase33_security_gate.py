import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('phase33_security_gate', ROOT/'scripts/phase33_security_gate.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def finding(cve='CVE-2026-116587', severity='HIGH', package='github.com/go-jose/go-jose/v3'):
    return {'id': cve, 'severity': severity, 'package': package, 'target': 'usr/bin/caddy'}


def fixture(proxy_findings=None, pg_findings=None, backend_findings=None):
    return {
        'backend': {'scanned': True, 'identity_verified': True, 'findings': backend_findings or []},
        'postgres': {'scanned': True, 'identity_verified': True, 'findings': pg_findings or []},
        'proxy': {'scanned': True, 'identity_verified': True,
                  'findings': [finding()] if proxy_findings is None else proxy_findings},
    }


class Phase33GateTests(unittest.TestCase):
    def test_reports_required(self):
        with self.assertRaises(ValueError):
            gate.analyse({'Results': []})
        with self.assertRaises(ValueError):
            gate.analyse({})

    def test_counts_severities_and_exposes_cves(self):
        data = gate.analyse({'Results': [{'Target': 'caddy', 'Vulnerabilities': [
            {'VulnerabilityID': 'CVE-A', 'Severity': 'HIGH', 'PkgName': 'pkg'},
            {'VulnerabilityID': 'CVE-B', 'Severity': 'CRITICAL', 'PkgName': 'pkg2'}]}]})
        self.assertEqual(data['counts']['HIGH'], 1)
        self.assertEqual(data['counts']['CRITICAL'], 1)
        self.assertEqual(data['findings'][0]['id'], 'CVE-A')

    def test_unknown_severity_is_not_ignored(self):
        self.assertEqual(gate.analyse({'Results': [{'Vulnerabilities': [
            {'Severity': 'SEVERE'}]}]})['counts']['UNKNOWN'], 1)

    def test_staging_allows_only_documented_single_caddy_high(self):
        result = gate.decide(fixture())
        self.assertEqual(result['disposable_rehearsal_gate'], 'PASS')
        self.assertFalse(result['production_ready'])
        self.assertEqual(result['production_gate'], 'BLOCKED')

    def test_unexpected_caddy_high_blocks(self):
        self.assertEqual(gate.decide(fixture(proxy_findings=[finding('CVE-OTHER')]))['disposable_rehearsal_gate'], 'BLOCKED')
        self.assertEqual(gate.decide(fixture(proxy_findings=[finding(), finding('CVE-OTHER')]))['disposable_rehearsal_gate'], 'BLOCKED')

    def test_unexpected_critical_blocks(self):
        self.assertEqual(gate.decide(fixture(pg_findings=[finding(severity='CRITICAL')]))['disposable_rehearsal_gate'], 'BLOCKED')
        self.assertEqual(gate.decide(fixture(proxy_findings=[finding(severity='CRITICAL')]))['disposable_rehearsal_gate'], 'BLOCKED')

    def test_backend_findings_block_even_if_medium(self):
        self.assertEqual(gate.decide(fixture(backend_findings=[finding(severity='MEDIUM')]))['disposable_rehearsal_gate'], 'BLOCKED')

    def test_missing_scan_identity_blocks(self):
        items = fixture()
        items['postgres']['identity_verified'] = False
        self.assertEqual(gate.decide(items)['disposable_rehearsal_gate'], 'BLOCKED')

    def test_missing_role_blocks(self):
        items = fixture()
        del items['proxy']
        self.assertEqual(gate.decide(items)['disposable_rehearsal_gate'], 'BLOCKED')

    def test_known_risk_never_production_ready(self):
        self.assertIn('CVE-2026-116587', ' '.join(gate.decide(fixture())['blocking_reasons']))

    def test_risk_register_and_disposable_runner(self):
        notes = (ROOT/'milestones/phase33/README.md').read_text(encoding='utf-8')
        runner = (ROOT/'scripts/run-phase33-disposable.py').read_text(encoding='utf-8')
        self.assertIn('BLOCKED', notes)
        self.assertIn('go.step.sm/crypto', notes)
        self.assertIn('run-phase32-staging-rehearsal.py', runner)
        self.assertIn('--ack-disposable', runner)
        self.assertIn('--ack-local-scan', runner)
        self.assertNotIn('down -v', runner)


if __name__ == '__main__':
    unittest.main()
