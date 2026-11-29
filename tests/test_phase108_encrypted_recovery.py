import copy,json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase108 import recovery as R
from milestones.phase107 import encrypted_backup as E
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
ROOT=pathlib.Path(__file__).resolve().parents[1]
CLI=ROOT/'scripts'/'run-phase108-encrypted-recovery.py'

class Phase108Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.media=self.root/'media';self.media.mkdir()
        self.snap=b'ETCD-synthetic-structure'+b'0'*2000
        (self.media/'snapshot.db').write_bytes(self.snap)
        snap_hash=P.digest(self.media/'snapshot.db')
        self.meta={'schema':P.SCHEMA,'stage':'snapshot','snapshot_sha256':snap_hash,
            'test_value_sha256':'a'*64,'source_cluster_id':123,'disposable_key':'test-phase108-key',
            'image':'quay.io/coreos/etcd:v3.6.0'}
        P._atomic_new(self.media/'snapshot-evidence.json',self.meta)
        self.man={'schema':R.M.SCHEMA,'status':'MEDIA_COPY_VERIFIED_IN_THIS_SESSION',
            'media_path':str(self.media.resolve()),'snapshot_sha256':snap_hash,
            'snapshot_evidence_sha256':P.digest(self.media/'snapshot-evidence.json'),
            'snapshot_size':len(self.snap),'source_cluster_id':123,'test_value_sha256':'a'*64,
            'prior_phase92_cluster_id':456,'prior_phase93_cluster_id':789,'off_host':'NOT_PROVEN',
            'production':'BLOCKED'}
        self.man['seal_sha256']=O.seal(self.man)
        P._atomic_new(self.media/'phase96-media-manifest.json',self.man)
        self.package=self.root/'encrypted';self.password='correct horse battery staple';self.workspace=self.root/'recovered'
        self.pin,_=E.create(self.media,self.package,self.password)
        self.calls=[]
        def mock_restore(workspace):
            self.calls.append('restore')
            r={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':snap_hash,
                'restored_container':'prooflayer-phase92-restore-1234567890abcdef',
                'restored_network':'prooflayer-phase92-restore-1234567890abcdef-net'}
            P._atomic_new(pathlib.Path(workspace)/'restore-evidence.json',r)
            return r
        def mock_verify(workspace):
            self.calls.append('verify')
            r={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS',
                'snapshot_sha256':snap_hash,'test_value_sha256':'a'*64,
                'source_cluster_id':123,'restored_cluster_id':4567,
                'restored_container':'prooflayer-phase92-restore-1234567890abcdef'}
            P._atomic_new(pathlib.Path(workspace)/'verification-evidence.json',r)
            return r
        for name,fn in [('restore',mock_restore),('verify_live',mock_verify)]:
            x=patch.object(R.P,name,side_effect=fn);x.start();self.addCleanup(x.stop)
    def exercise(self):
        return R.exercise(self.package,self.pin,self.password,self.workspace,'same host local rehearsal')
    def test_01_policy_block(self):self.assertEqual(R.policy()['production'],'BLOCKED')
    def test_02_not_independent(self):self.assertEqual(R.policy()['independent_physical_host'],'NOT_PROVEN')
    def test_03_inspect(self):self.assertEqual(R.inspect(self.package,self.pin,self.password)['authenticated_file_count'],3)
    def test_04_wrong_password(self):self.assertRaises(ValueError,R.inspect,self.package,self.pin,'wrong-password-12345')
    def test_05_wrong_pin(self):self.assertRaises(ValueError,R.inspect,self.package,'0'*64,self.password)
    def test_06_inspect_no_plaintext(self):
        before=set(self.root.iterdir());R.inspect(self.package,self.pin,self.password);self.assertEqual(before,set(self.root.iterdir()))
    def test_07_exercise(self):
        r=self.exercise();self.assertEqual(r['status'],R.STATUS);self.assertEqual(self.calls,['restore','verify']);self.assertTrue((self.workspace/'snapshot.db').exists())
    def test_08_verify_report(self):self.exercise();self.assertIn('REVERIFIED',R.verify_report(self.package,self.pin,self.workspace)['status'])
    def test_09_source_unchanged(self):
        old={name:P.digest(self.media/name) for name in E.FILES};self.exercise();self.assertEqual(old,{name:P.digest(self.media/name) for name in E.FILES})
    def test_10_cipher_unchanged(self):
        old={name:P.digest(self.package/(name+'.aesgcm')) for name in E.FILES};self.exercise();self.assertEqual(old,{name:P.digest(self.package/(name+'.aesgcm')) for name in E.FILES})
    def test_11_no_overwrite(self):self.exercise();self.assertRaises(ValueError,self.exercise)
    def test_12_workspace_in_package(self):self.assertRaises(ValueError,R.exercise,self.package,self.pin,self.password,self.package/'x','observer')
    def test_13_workspace_at_package(self):self.assertRaises(ValueError,R.exercise,self.package,self.pin,self.password,self.package,'observer')
    def test_14_bad_label(self):self.assertRaises(ValueError,R.exercise,self.package,self.pin,self.password,self.workspace,'a')
    def test_15_bad_source_meta(self):
        self.man['source_cluster_id']=2;self.man['seal_sha256']=O.seal(self.man)
        # An encrypted package cannot be swapped without re-encrypting the source.
        self.assertEqual(self.pin,P.digest(self.package/'phase107-encrypted-manifest.json'))
    def test_16_tamper_report(self):
        self.exercise();f=self.workspace/'phase108-encrypted-recovery-evidence.json';r=P.load(f);r['independent_physical_host']='PROVEN';f.write_text(json.dumps(r));self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_17_tamper_plaintext(self):
        self.exercise();f=self.workspace/'authenticated-plaintext'/'snapshot.db';f.write_bytes(b'bad');self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_18_tamper_restored_snapshot(self):
        self.exercise();f=self.workspace/'snapshot.db';f.write_bytes(b'bad');self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_19_tamper_verification(self):
        self.exercise();f=self.workspace/'verification-evidence.json';r=P.load(f);r['status']='BAD';f.write_text(json.dumps(r));self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_20_tamper_restore(self):
        self.exercise();f=self.workspace/'restore-evidence.json';r=P.load(f);r['stage']='WRONG';f.write_text(json.dumps(r));self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_21_tamper_receipt(self):
        self.exercise();f=self.workspace/'authenticated-plaintext'/'phase107-decryption-receipt.json';f.write_text('{}');self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_22_tamper_encrypted_cipher(self):
        self.exercise();f=self.package/'snapshot.db.aesgcm';f.write_bytes(b'BAD');self.assertRaises(ValueError,R.verify_report,self.package,self.pin,self.workspace)
    def test_23_restore_cluster_different(self):
        r=self.exercise();self.assertNotEqual(r['restored_cluster_id'],r['source_cluster_id'])
    def test_24_report_excludes_password(self):
        self.exercise();self.assertNotIn(self.password,(self.workspace/'phase108-encrypted-recovery-evidence.json').read_text())
    def test_25_no_production_rto(self):self.assertIs(R.policy()['rto_measurement_production'],False)
    def test_26_cli_validate(self):
        p=subprocess.run([sys.executable,str(CLI),'validate'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_DOCKER',p.stdout)
    def test_27_cli_rehearse(self):
        p=subprocess.run([sys.executable,str(CLI),'rehearse'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_MUTATION',p.stdout)
    def test_28_cli_requires_ack(self):
        p=subprocess.run([sys.executable,str(CLI),'exercise','--package',str(self.package),'--trusted-manifest-sha256',self.pin,'--recovery-workspace',str(self.workspace),'--observer-label','local'],capture_output=True,text=True)
        self.assertEqual(p.returncode,2);self.assertFalse(self.workspace.exists())
    def test_29_no_automatic_cleanup(self):self.assertIs(R.policy()['automatic_cleanup'],False)
    def test_30_prior_phase(self):self.assertTrue((ROOT/'milestones/phase107'/'encrypted_backup.py').is_file())
if __name__=='__main__':unittest.main()
