"""Static safety checks for the Phase21 ephemeral Docker integration fixture."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = (ROOT / 'milestones/phase21/compose.phase21.yml').read_text(encoding='utf-8')
RUN = (ROOT / 'scripts/run-phase21-https-postgres.py').read_text(encoding='utf-8')
SEED = (ROOT / 'scripts/phase21_seed.py').read_text(encoding='utf-8')
BACKEND = (ROOT / 'src/prooflayer/phase21_postgres_backend.py').read_text(encoding='utf-8')


class Phase21DisposableSafetyTests(unittest.TestCase):
    def test_ephemeral_database_has_no_host_port_or_named_volume(self):
        db_block = COMPOSE.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        self.assertIn('postgres:16.15-alpine', db_block)
        self.assertIn('/var/lib/postgresql/data', db_block)
        self.assertNotIn('ports:', db_block)
        self.assertNotIn('pgdata:', COMPOSE)

    def test_proxy_bound_to_loopback_only(self):
        self.assertIn('127.0.0.1:18443:8443', COMPOSE)
        self.assertIn('internal: true', COMPOSE)
        backend = COMPOSE.split('  backend:', 1)[1].split('  proxy:', 1)[0]
        self.assertNotIn('ports:', backend)
        self.assertIn('networks: [isolated]', backend)

    def test_never_run_billing_draft_or_original_staging(self):
        self.assertIn('0001_foundation.sql', COMPOSE)
        self.assertNotIn('REVIEW_ONLY_0003', COMPOSE + RUN + SEED + BACKEND)
        self.assertNotIn('prooflayer_disposable_phase15', COMPOSE + RUN + SEED + BACKEND)
        self.assertIn('prooflayer_phase21_disposable', BACKEND)
        self.assertIn('non-disposable database target', BACKEND)

    def test_seed_uses_least_privilege_and_two_tenants(self):
        self.assertIn('NOBYPASSRLS', SEED)
        self.assertIn('GRANT UPDATE (revoked_at) ON sessions', SEED)
        self.assertIn('GRANT INSERT ON sessions', SEED)
        self.assertIn('for label in ("a", "b")', SEED)
        self.assertIn('len(rows) != 8', SEED)

    def test_runner_requires_consent_and_uses_no_down_v(self):
        self.assertIn('--ack-disposable', RUN)
        self.assertIn('secrets.token_hex(5)', RUN)
        self.assertIn("compose('down', '--remove-orphans'", RUN)
        self.assertNotIn("'down', '-v'", RUN)
        self.assertIn('PHASE21_POSTGRES_HTTPS_SMOKE', RUN)

    def test_backend_uses_postgres_auth_with_origin_policy(self):
        self.assertIn('PostgresAuthService(factory)', BACKEND)
        self.assertIn('PostgresTenantDirectory(factory)', BACKEND)
        self.assertIn('BrowserOriginPolicy', BACKEND)
        self.assertNotIn('InMemoryAuthStore', BACKEND)
        self.assertNotIn('BillingHTTPAPI', BACKEND)


if __name__ == '__main__':
    unittest.main()
