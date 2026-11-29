import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
class Phase32VendorIntegrationTests(unittest.TestCase):
    def test_vendor_images_and_isolation(self):
        compose=(ROOT/'milestones/phase32/compose.phase32.yml').read_text()
        self.assertIn('prooflayer-phase32-postgres:test',compose)
        self.assertIn('prooflayer-phase32-caddy:test',compose)
        self.assertIn('127.0.0.1:18443:8443',compose)
        self.assertIn('internal: true',compose)
        self.assertIn('/var/lib/postgresql/data',compose)
        self.assertNotIn('REVIEW_ONLY_0003',compose)
        pg=compose.split('  postgres:',1)[1].split('  seed:',1)[0]
        backend=compose.split('  backend:',1)[1].split('  proxy:',1)[0]
        self.assertNotIn('ports:',pg)
        self.assertNotIn('ports:',backend)
    def test_runner_reuses_full_phase31_rehearsal(self):
        runner=(ROOT/'scripts/run-phase32-staging-rehearsal.py').read_text()
        for token in ('--ack-disposable','PHASE32_LOCAL_VENDOR_IMAGE_IDENTITIES',
                      'PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS',
                      'PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS',
                      'PHASE32_ALPINE_CADDY_MONITORING_SMOKE',
                      'go.step.sm' if False else 'prooflayer-phase32-caddy:test',
                      'prooflayer-phase32-postgres:test',
                      'all eight restored tenant tables retain forced RLS'):
            self.assertIn(token,runner)
        self.assertNotIn("compose('down', '-v'",runner)
    def test_unresolved_caddy_risk_explicit(self):
        text=(ROOT/'milestones/phase32/README.txt').read_text()
        self.assertIn('CVE-2026-116587',text)
        self.assertIn('NOT PRODUCTION',text)

if __name__=='__main__': unittest.main()
