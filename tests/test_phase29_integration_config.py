from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]

class Phase29ConfigurationTests(unittest.TestCase):
    def test_disposable_compose_database_tmpfs(self):
        s=(ROOT/'milestones/phase29/compose.phase29.yml').read_text()
        postgres=s.split('  postgres:',1)[1].split('  seed:',1)[0]
        self.assertIn('/var/lib/postgresql/data',postgres)
        self.assertNotIn('ports:',postgres)
        self.assertNotIn('REVIEW_ONLY_0003',s)
        self.assertIn('internal: true',s)
    def test_new_images_and_loopback_only(self):
        s=(ROOT/'milestones/phase29/compose.phase29.yml').read_text()
        self.assertIn('caddy:2.11.9-alpine',s)
        self.assertIn('127.0.0.1:18443:8443',s)
        self.assertIn('milestones/phase29/Dockerfile.backend',s)
    def test_offline_hashed_install(self):
        s=(ROOT/'milestones/phase29/Dockerfile.backend').read_text()
        for t in ('FROM python:3.12-alpine','--no-index','--require-hashes','--find-links','USER 65532:65532'):
            self.assertIn(t,s)
        self.assertNotIn('pip download',s)
    def test_runner_has_isolated_project_and_cleanup(self):
        s=(ROOT/'scripts/run-phase29-alpine-https.py').read_text()
        self.assertIn('prooflayer-phase29-',s)
        self.assertIn("compose('down', '--remove-orphans'",s)
        self.assertNotIn("'down', '-v'",s)
    def test_original_phase23_unchanged(self):
        s=(ROOT/'milestones/phase23/compose.phase23.yml').read_text()
        self.assertIn('caddy:2.10.2-alpine',s)
        self.assertIn('milestones/phase23/Dockerfile.backend',s)
