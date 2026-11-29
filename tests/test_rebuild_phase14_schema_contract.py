import unittest, tempfile
from pathlib import Path
from prooflayer.foundation.staging_schema_contract import review, ContractMismatch

ROOT=Path(__file__).resolve().parents[1]
class TestPhase14SchemaContract(unittest.TestCase):
    def test_current_review(self):
        result=review(ROOT)
        self.assertEqual(result['status'],'PASS_STATIC_ONLY',result['findings'])
        self.assertGreaterEqual(result['checks'],15)
    def fixture(self):
        tmp=tempfile.TemporaryDirectory()
        root=Path(tmp.name)
        for p in ('migrations/0001_foundation.sql','drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'):
            (root/p).parent.mkdir(parents=True,exist_ok=True)
            (root/p).write_bytes((ROOT/p).read_bytes())
        self.addCleanup(tmp.cleanup)
        return root
    def test_missing_composite_event_fk(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text().replace('FOREIGN KEY (tenant_id, subscription_id)','FOREIGN KEY (subscription_id)'),encoding='utf-8')
        self.assertEqual(review(root)['status'],'FAIL_STATIC')
    def test_dropped_forced_rls(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text().replace('ALTER TABLE tenant_subscriptions FORCE ROW LEVEL SECURITY;',''),encoding='utf-8')
        self.assertEqual(review(root)['status'],'FAIL_STATIC')
    def test_missing_idempotency(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text().replace('UNIQUE (tenant_id, idempotency_key)','UNIQUE (idempotency_key)'),encoding='utf-8')
        self.assertEqual(review(root)['status'],'FAIL_STATIC')
    def test_destructive_ddl(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text()+'\nDROP TABLE users;',encoding='utf-8')
        self.assertEqual(review(root)['status'],'FAIL_STATIC')
    def test_sensitive_plan_catalog(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text().replace('display_name TEXT NOT NULL,','display_name TEXT NOT NULL,\n tenant_id UUID,'),encoding='utf-8')
        self.assertEqual(review(root)['status'],'FAIL_STATIC')
    def test_symlink_refused(self):
        root=self.fixture(); p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        backup=root/'drafts/copy.sql'; p.rename(backup)
        try: p.symlink_to(backup)
        except OSError: self.skipTest('cannot create symlinks')
        with self.assertRaises(ContractMismatch): review(root)
    def test_source_hash_changes(self):
        root=self.fixture(); original=review(root)['sha256']
        p=root/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'
        p.write_text(p.read_text()+'\n-- harmless comment',encoding='utf-8')
        self.assertNotEqual(original,review(root)['sha256'])
if __name__=='__main__': unittest.main()
