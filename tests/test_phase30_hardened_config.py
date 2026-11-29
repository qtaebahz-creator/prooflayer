from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Phase30HardenedConfigurationTests(unittest.TestCase):
    def test_multistage_offline_locked_wheels(self):
        s = (ROOT/'milestones/phase30/Dockerfile.backend').read_text()
        for token in ('AS builder', 'AS runtime', '--no-index', '--require-hashes',
                      '--target /opt/prooflayer-site', 'COPY --from=builder',
                      'apk upgrade --no-cache zlib', 'pip uninstall --yes pip',
                      'USER 65532:65532'):
            self.assertIn(token, s)
        self.assertNotIn('pip download', s)
    def test_disposable_database_and_loopback_only(self):
        s = (ROOT/'milestones/phase30/compose.phase30.yml').read_text()
        postgres = s.split('  postgres:',1)[1].split('  seed:',1)[0]
        backend = s.split('  backend:',1)[1].split('  proxy:',1)[0]
        self.assertIn('/var/lib/postgresql/data', postgres)
        self.assertNotIn('ports:', postgres)
        self.assertNotIn('ports:', backend)
        self.assertIn('127.0.0.1:18443:8443', s)
        self.assertIn('internal: true', s)
        self.assertIn('milestones/phase30/Dockerfile.backend', s)
        self.assertIn('PYTHONPATH: /opt/prooflayer-site:/work/src', s)
        self.assertNotIn('REVIEW_ONLY_0003', s)
    def test_runner_isolated_cleanup(self):
        s = (ROOT/'scripts/run-phase30-alpine-https.py').read_text()
        self.assertIn('prooflayer-phase30-', s)
        self.assertIn("compose('down', '--remove-orphans'", s)
        self.assertNotIn("'down', '-v'", s)
        self.assertIn("compose('pause', 'postgres'", s)
    def test_original_phase29_preserved(self):
        self.assertIn('milestones/phase29/Dockerfile.backend', (ROOT/'milestones/phase29/compose.phase29.yml').read_text())

    def test_disposable_e2e_auth_tenant_and_session_scenarios(self):
        s = (ROOT/'scripts/run-phase30-alpine-https.py').read_text()
        for check in ('incorrect-password', 'only-', 'mixed_cookie',
                      'cross-origin login denied', 'login without Origin denied',
                      "compose('restart', 'backend'", "'/v1/auth/logout'",
                      'expired session rejected', 'PHASE30_DISPOSABLE_TENANT_AUTH_HTTPS',
                      "compose('pause', 'postgres'",
                      'PHASE30_ALPINE_CADDY_MONITORING_SMOKE'):
            self.assertIn(check, s)

    def test_no_production_target_or_migration_in_phase30_runner(self):
        s = (ROOT/'scripts/run-phase30-alpine-https.py').read_text()
        self.assertIn('--ack-disposable', s)
        self.assertIn('prooflayer_phase21_disposable', s)
        self.assertIn("'REVIEW_ONLY_0003' in source", s)
        self.assertNotIn("compose('down', '-v'", s)
