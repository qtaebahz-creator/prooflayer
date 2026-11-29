"""Offline safety regression checks for Phase 17's optional real-DB suite."""
import ast
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
RUNNER=ROOT/'scripts/run-phase17-postgres.py'
DRAFT=ROOT/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
CASES=ROOT/'scripts/phase17_billing_cases.py'

class Phase17GuardTests(unittest.TestCase):
    def test_runner_is_syntactically_valid(self):
        ast.parse(RUNNER.read_text(encoding='utf-8'))
    def test_cases_are_syntactically_valid(self):
        ast.parse(CASES.read_text(encoding='utf-8'))
    def test_runner_has_disposable_acknowledgment(self):
        self.assertIn('--ack-disposable-billing-draft',RUNNER.read_text(encoding='utf-8'))
    def test_runner_has_no_user_database_url(self):
        self.assertNotIn('DATABASE_URL',RUNNER.read_text(encoding='utf-8'))
    def test_runner_has_new_database_name(self):
        self.assertIn('prooflayer_disposable_phase17',RUNNER.read_text(encoding='utf-8'))
    def test_runner_reuses_ephemeral_docker(self):
        text=RUNNER.read_text(encoding='utf-8')
        self.assertIn('docker_cluster(password)',text)
        self.assertIn('secrets.token_urlsafe(32)',text)
    def test_draft_kept_outside_migrations(self):
        self.assertTrue(DRAFT.is_file())
        self.assertFalse((ROOT/'migrations/0003_billing_lifecycle.sql').exists())
    def test_draft_enforces_tenant_rls(self):
        sql=DRAFT.read_text(encoding='utf-8').lower()
        self.assertEqual(sql.count('force row level security'),2)
        self.assertIn('unique (tenant_id, idempotency_key)',sql)
        self.assertIn('references tenant_subscriptions(tenant_id, subscription_id)',sql)
    def test_critical_live_scenarios_present(self):
        text=CASES.read_text(encoding='utf-8')
        for name in ('test_concurrent_same_key_only_one_event','test_rollback_when_event_insert_denied',
                     'test_cross_tenant_access_denied','test_rls_billing_tables_and_non_bypass_role'):
            self.assertIn(name,text)
    def test_draft_never_autoruns_at_startup(self):
        text=(ROOT/'src/prooflayer/foundation/billing_persistence.py').read_text(encoding='utf-8')
        self.assertIn('Billing lifecycle writes are disabled',text)

if __name__=='__main__': unittest.main()
