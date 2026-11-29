import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from prooflayer.foundation.staging_readiness import REQUIRED_FILES
from prooflayer.foundation.staging_integrations import evaluate, source_manifest, AUDIT_SOURCES

class Phase13AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for rel in set(REQUIRED_FILES) | set(AUDIT_SOURCES):
            p = self.root/rel
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text('test fixture')
        self.env = dict(
            PROOFLAYER_STAGING_DATABASE_URL='postgresql://fake:secret@127.0.0.1:5433/prooflayer_disposable_phase13',
            PROOFLAYER_DISPOSABLE_STAGING='I_ACKNOWLEDGE_DISPOSABLE',
            PROOFLAYER_TEST_TENANT_A=str(uuid4()),
            PROOFLAYER_TEST_TENANT_B=str(uuid4()),
            PROOFLAYER_BACKUP_VERIFIED='YES',
            PROOFLAYER_RESTORE_REHEARSAL_CONFIRMED='YES',
            PROOFLAYER_FIXTURES_CONFIRMED='YES',
            PROOFLAYER_PHASE13_LIVE_READ_ONLY='I_AUTHORIZE_READ_ONLY_AUDIT'
        )
        self.calls=[]
    def base(self, *args):
        self.calls.append('base');return {'status':'PASS','checks':{'a':1}}
    def boundary(self,*args):
        self.calls.append('boundary');return {'status':'PASS','checks':{'b':1}}
    def test_offline_never_connects(self):
        result=evaluate(self.root,self.env,base_run=self.base,boundary_run=self.boundary)
        self.assertEqual(result['status'],'READY_FOR_OPERATOR_REVIEW')
        self.assertFalse(result['live_executed']);self.assertEqual(self.calls,[])
    def test_live_success_sequence(self):
        result=evaluate(self.root,self.env,live=True,base_run=self.base,boundary_run=self.boundary)
        self.assertEqual(result['status'],'PASSED_READ_ONLY_AUDITS');self.assertEqual(self.calls,['base','boundary'])
    def test_unready_fails_closed(self):
        del self.env['PROOFLAYER_BACKUP_VERIFIED']
        self.assertEqual(evaluate(self.root,self.env,live=True,base_run=self.base)['status'],'BLOCKED')
        self.assertEqual(self.calls,[])
    def test_live_requires_separate_authorization(self):
        del self.env['PROOFLAYER_PHASE13_LIVE_READ_ONLY']
        self.assertEqual(evaluate(self.root,self.env,live=True,base_run=self.base)['status'],'BLOCKED')
        self.assertEqual(self.calls,[])
    def test_remote_target_blocked(self):
        self.env['PROOFLAYER_STAGING_DATABASE_URL']='postgresql://u:p@host.example:5433/prooflayer_disposable_phase13'
        self.assertEqual(evaluate(self.root,self.env,live=True,base_run=self.base)['status'],'BLOCKED')
        self.assertEqual(self.calls,[])
    def test_missing_source_manifest_blocked(self):
        (self.root/AUDIT_SOURCES[-1]).unlink()
        self.assertEqual(evaluate(self.root,self.env,live=True,base_run=self.base)['status'],'BLOCKED')
    def test_base_failure_skips_boundary(self):
        def failing(*args):
            self.calls.append('base');return {'status':'FAIL','findings':['bad policy']}
        result=evaluate(self.root,self.env,live=True,base_run=failing,boundary_run=self.boundary)
        self.assertEqual(result['status'],'FAILED_BASE_RLS');self.assertEqual(self.calls,['base'])
    def test_boundary_failure(self):
        def failing(*args):return {'status':'FAIL','findings':['leak']}
        self.assertEqual(evaluate(self.root,self.env,live=True,base_run=self.base,boundary_run=failing)['status'],'FAILED_SESSION_BOUNDARY')
    def test_driver_exception_redacted(self):
        def failing(*args):raise RuntimeError('postgresql://user:SECRET@localhost')
        result=evaluate(self.root,self.env,live=True,base_run=failing)
        self.assertNotIn('SECRET',str(result));self.assertEqual(result['status'],'REFUSED_OR_UNAVAILABLE')
    def test_manifest_is_stable(self):
        self.assertEqual(source_manifest(self.root),source_manifest(self.root))
    def test_manifest_changes_on_edit(self):
        before=source_manifest(self.root)
        (self.root/AUDIT_SOURCES[0]).write_text('changed')
        self.assertNotEqual(before,source_manifest(self.root))
    def test_manifest_rejects_symlink(self):
        p=self.root/AUDIT_SOURCES[0];p.unlink()
        try:p.symlink_to(self.root/AUDIT_SOURCES[1])
        except (OSError,NotImplementedError):self.skipTest('symlinks unavailable')
        with self.assertRaises(Exception):source_manifest(self.root)
    def test_no_dsn_in_report(self):
        r=evaluate(self.root,self.env,live=True,base_run=self.base,boundary_run=self.boundary)
        self.assertNotIn('secret',str(r))

if __name__=='__main__':unittest.main()
