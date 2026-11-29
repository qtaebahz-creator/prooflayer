"""Static audit tests: check both expected safe config and plausible mutations."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('phase24_audit', ROOT/'scripts/phase24_readiness_audit.py')
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)
FILES = (ROOT/'milestones/phase23/compose.phase23.yml', ROOT/'milestones/phase23/Dockerfile.backend',
         ROOT/'milestones/phase23/Caddyfile', ROOT/'scripts/run-phase23-monitoring.py')
SOURCES = tuple(f.read_text(encoding='utf-8') for f in FILES)

class Phase24AuditTests(unittest.TestCase):
    def test_safe_disposable_configuration_passes(self):
        report = AUDIT.evaluate(*SOURCES)
        self.assertEqual(report['status'],'STATIC_GUARDS_PASS_NOT_PRODUCTION_READY')
        self.assertFalse(report['blockers'])
        self.assertTrue(all(report['checks'].values()))
        self.assertTrue(report['limitations'])

    def test_blocks_public_database(self):
        bad = SOURCES[0].replace('    tmpfs:\n      - /var/lib/postgresql/data',
                                 '    ports: ["5432:5432"]\n    tmpfs:\n      - /var/lib/postgresql/data')
        self.assertIn('database_not_published', AUDIT.evaluate(bad,*SOURCES[1:])['blockers'])

    def test_blocks_public_https(self):
        bad = SOURCES[0].replace('127.0.0.1:18443:8443', '0.0.0.0:18443:8443')
        self.assertIn('ingress_loopback_only', AUDIT.evaluate(bad,*SOURCES[1:])['blockers'])

    def test_blocks_backend_port(self):
        bad = SOURCES[0].replace('    expose: ["8090"]','    ports: ["8090:8090"]\n    expose: ["8090"]')
        self.assertIn('backend_not_published', AUDIT.evaluate(bad,*SOURCES[1:])['blockers'])

    def test_blocks_bad_healthcheck(self):
        bad = SOURCES[0].replace('http://127.0.0.1:8090/livez','http://127.0.0.1:8090/readyz')
        self.assertIn('application_liveness_healthcheck', AUDIT.evaluate(bad,*SOURCES[1:])['blockers'])

    def test_blocks_removed_disposable_ack(self):
        bad = SOURCES[3].replace("'--ack-disposable'", "'--unsafe'")
        self.assertIn('explicit_disposable_ack', AUDIT.evaluate(*SOURCES[:3],bad)['blockers'])

    def test_blocks_removed_new_privileges_guard(self):
        bad = SOURCES[0].replace('    security_opt: ["no-new-privileges:true"]','    security_opt: []',1)
        self.assertIn('nonprivileged_containers', AUDIT.evaluate(bad,*SOURCES[1:])['blockers'])

    def test_malformed_compose_fails_closed(self):
        self.assertEqual(AUDIT.evaluate('services: {}',*SOURCES[1:])['status'],'BLOCKED')

    def test_blocks_insecure_proxy(self):
        bad = SOURCES[2]+'\ntls_insecure_skip_verify'
        self.assertIn('no_insecure_global_trust', AUDIT.evaluate(*SOURCES[:2],bad,SOURCES[3])['blockers'])

    def test_does_not_need_docker_or_database(self):
        import subprocess
        self.assertNotIn('subprocess', (ROOT/'scripts/phase24_readiness_audit.py').read_text())
        self.assertNotIn('docker ', (ROOT/'scripts/phase24_readiness_audit.py').read_text().split('def main',1)[-1])
