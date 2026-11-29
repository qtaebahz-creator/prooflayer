import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from prooflayer.foundation.staging_readiness import assess, REQUIRED_FILES

class TestReadiness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in REQUIRED_FILES:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('placeholder')
        self.cfg = {
            'PROOFLAYER_STAGING_DATABASE_URL': 'postgresql://test:secret@127.0.0.1:5433/prooflayer_disposable_phase12',
            'PROOFLAYER_DISPOSABLE_STAGING':'I_ACKNOWLEDGE_DISPOSABLE',
            'PROOFLAYER_TEST_TENANT_A':str(uuid4()),
            'PROOFLAYER_TEST_TENANT_B':str(uuid4()),
            'PROOFLAYER_RESTORE_REHEARSAL_CONFIRMED':'YES',
            'PROOFLAYER_BACKUP_VERIFIED':'YES',
            'PROOFLAYER_FIXTURES_CONFIRMED':'YES'
        }
    def test_all_attestations_only_manual_ready(self):
        self.assertEqual(assess(self.root,self.cfg)['status'],'READY_FOR_MANUAL_AUDIT')
    def test_default_blocked(self):
        self.assertEqual(assess(self.root,{})['status'],'BLOCKED')
    def test_not_leak_secret(self):
        self.assertNotIn('secret',str(assess(self.root,self.cfg)))
    def test_remote_db_rejected(self):
        self.cfg['PROOFLAYER_STAGING_DATABASE_URL']='postgresql://test:secret@external.example:5433/prooflayer_disposable_phase12'
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_query_override_rejected(self):
        self.cfg['PROOFLAYER_STAGING_DATABASE_URL'] += '?host=external.example'
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_missing_fixture(self):
        self.cfg['PROOFLAYER_FIXTURES_CONFIRMED']='NO'
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_missing_backup(self):
        self.cfg['PROOFLAYER_BACKUP_VERIFIED']='NO'
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_missing_restore(self):
        self.cfg['PROOFLAYER_RESTORE_REHEARSAL_CONFIRMED']='NO'
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_missing_code(self):
        (self.root/REQUIRED_FILES[0]).unlink()
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')
    def test_same_tenant_rejected(self):
        self.cfg['PROOFLAYER_TEST_TENANT_B']=self.cfg['PROOFLAYER_TEST_TENANT_A']
        self.assertEqual(assess(self.root,self.cfg)['status'],'BLOCKED')

if __name__=='__main__': unittest.main()
