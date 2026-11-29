from pathlib import Path
import tempfile
import unittest
from prooflayer.foundation.phase15_fixture_guard import review, FixtureRejected

ROOT=Path(__file__).resolve().parents[1]
TEMPLATE=ROOT.joinpath('compose.staging.phase15.yml').read_text(encoding='utf8')

class FixtureTest(unittest.TestCase):
    def run_fixture(self, value):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'compose.yml'
            p.write_text(value,encoding='utf8')
            return review(p)
    def test_original_passes_static_only(self):
        r=review(ROOT/'compose.staging.phase15.yml')
        self.assertEqual(r['status'],'PASS_STATIC_ONLY')
    def test_remote_public_binding_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE.replace('127.0.0.1:55433','0.0.0.0:55433'))['status'],'BLOCKED')
    def test_original_profile_path_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE+'\n# .prooflayer\n')['status'],'BLOCKED')
    def test_auto_migration_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE+'\n# 0003_billing_lifecycle.sql\n')['status'],'BLOCKED')
    def test_privileged_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE+'\n# privileged: true\n')['status'],'BLOCKED')
    def test_second_service_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE.replace('volumes:\n  phase15_disposable_pgdata:', 'volumes:\n  phase15_disposable_pgdata:').replace('    healthcheck:', '  extra-service:\n    image: alpine\n    healthcheck:'))['status'],'BLOCKED')
    def test_missing_password_gate_refused(self):
        self.assertEqual(self.run_fixture(TEMPLATE.replace('${PROOFLAYER_STAGING_ADMIN_PASSWORD:?Set a unique disposable-only password}','sample'))['status'],'BLOCKED')
    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            actual=Path(d)/'actual'; actual.write_text(TEMPLATE)
            link=Path(d)/'link'
            try:
                link.symlink_to(actual)
            except OSError as exc:
                # WinError 1314: symlink creation requires elevated privilege or
                # Developer Mode; inability to set up the fixture is not a
                # failure of ProofLayer's symlink rejection logic.
                if getattr(exc, 'winerror', None) == 1314:
                    self.skipTest('Windows user cannot create symlink (WinError 1314)')
                raise
            with self.assertRaises(FixtureRejected): review(link)
    def test_oversized_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'compose'; p.write_text(TEMPLATE+' '*22000)
            with self.assertRaises(FixtureRejected): review(p)
