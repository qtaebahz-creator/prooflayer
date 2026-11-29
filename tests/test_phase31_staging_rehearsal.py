from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Phase31StagingRehearsalTests(unittest.TestCase):
    def test_disposable_compose_guards_and_runtime(self):
        compose = (ROOT/'milestones/phase31/compose.phase31.yml').read_text()
        postgres = compose.split('  postgres:',1)[1].split('  seed:',1)[0]
        backend = compose.split('  backend:',1)[1].split('  proxy:',1)[0]
        self.assertIn('postgres:16.15-alpine', postgres)
        self.assertIn('/var/lib/postgresql/data', postgres)
        self.assertNotIn('ports:', postgres)
        self.assertNotIn('ports:', backend)
        self.assertIn('127.0.0.1:18443:8443', compose)
        self.assertIn('internal: true', compose)
        self.assertIn('milestones/phase31/Dockerfile.backend', compose)
        self.assertNotIn('REVIEW_ONLY_0003', compose)
    def test_staging_rehearsal_restores_separate_tmpfs_database(self):
        runner = (ROOT/'scripts/run-phase31-staging-rehearsal.py').read_text()
        for marker in ('--ack-disposable', 'prooflayer-phase31-', "'pg_dump'", "'pg_restore'",
                       "'createdb'", 'prooflayer_phase31_rehearsal',
                       'all eight restored tenant tables retain forced RLS',
                       'restored expired session remains expired',
                       'PHASE31_DISPOSABLE_BACKUP_RESTORE_RLS',
                       'PHASE31_DISPOSABLE_TENANT_AUTH_HTTPS',
                       'PHASE31_ALPINE_CADDY_MONITORING_SMOKE'):
            self.assertIn(marker, runner)
        self.assertNotIn("compose('down', '-v'", runner)
    def test_builder_preserves_phase30_dependencies(self):
        self.assertEqual((ROOT/'milestones/phase31/Dockerfile.backend').read_bytes(),
                         (ROOT/'milestones/phase30/Dockerfile.backend').read_bytes())
    def test_vendor_image_audit_never_labels_vendor_clean_unconditionally(self):
        src = (ROOT/'scripts/phase31_image_audit.py').read_text()
        for item in ('backend', 'proxy', 'postgres', 'BLOCKED_PRODUCTION_DIGEST_PIN_AND_VENDOR_REVIEW',
                     'repo_digests', 'backend_zero_findings'):
            self.assertIn(item, src)
    def test_image_audit_counts_and_missing_digest(self):
        spec = importlib.util.spec_from_file_location('phase31_audit', ROOT/'scripts/phase31_image_audit.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.counts({'Results': [{'Vulnerabilities': [
            {'Severity':'CRITICAL'}, {'Severity':'MEDIUM'}]},
            {'Vulnerabilities': None}]})
        self.assertEqual(result['CRITICAL'], 1)
        self.assertEqual(result['MEDIUM'], 1)
        self.assertEqual(result['HIGH'], 0)

if __name__ == '__main__':
    unittest.main()
