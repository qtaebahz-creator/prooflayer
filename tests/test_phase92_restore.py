import base64,hashlib,json,pathlib,tempfile,unittest,subprocess,sys
from unittest.mock import patch
from milestones.phase92 import restore as R
from milestones.phase87 import lab as L

ROOT=pathlib.Path(__file__).resolve().parents[1]

class Phase92Tests(unittest.TestCase):
    def test_01_policy(self):
        self.assertEqual(R.policy()['production'],'BLOCKED')
        self.assertFalse(R.policy()['storage_loss_recovery_proven'])
    def test_02_scope(self):self.assertFalse(R.policy()['source_cluster_modified_by_phase92'])
    def test_03_offline(self):
        with patch.object(R,'exec_checked',side_effect=AssertionError('no docker')):self.assertIn('NO_DOCKER',R.dry_run()['status'])
    def test_04_dry_safe(self):self.assertFalse(R.dry_run()['destructive_source_actions'])
    def test_05_dry_no_delete(self):self.assertFalse(R.dry_run()['automatic_cleanup'])
    def test_06_image(self):
        with self.assertRaises(ValueError):L.image_check('etcd:latest')
    def test_07_pinned(self):self.assertTrue(L.image_check('gcr.io/etcd-development/etcd@sha256:'+'1'*64))
    def test_08_mount_readonly(self):
        with tempfile.TemporaryDirectory() as d:self.assertIn('readonly',R._mount(d,'/safe',True))
    def test_09_mount_reject_comma(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'a,b';p.mkdir()
            with self.assertRaises(ValueError):R._mount(p,'/bad')
    def test_10_sidecar_readonly(self):
        with patch.object(R,'exec_checked',return_value='{}') as r:
            R._sidecar('gcr.io/etcd-development/etcd@sha256:'+'1'*64,'none',[], '/usr/local/bin/etcdutl',['snapshot','status','x'])
            a=r.call_args.args[0];self.assertIn('--read-only',a);self.assertIn('none',a)
    def test_11_no_shell(self):
        with patch.object(R.subprocess,'run') as m:
            m.return_value.returncode=0;m.return_value.stdout='ok'
            R.exec_checked(['docker','version'])
            self.assertIs(m.call_args.kwargs['check'],False)
    def test_12_failure_redacted(self):
        with patch.object(R.subprocess,'run') as m:
            m.return_value.returncode=9;m.return_value.stderr='secret=TOPSECRET';m.return_value.stdout=''
            with self.assertRaises(ValueError) as ctx:R.exec_checked(['docker','x'])
            self.assertNotIn('TOPSECRET',str(ctx.exception))
    def test_13_status_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'x';p.write_text('bad')
            with self.assertRaises(ValueError):R.load(p)
    def test_14_load_bom(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'x';p.write_bytes(b'\xef\xbb\xbf{}')
            self.assertEqual(R.load(p),{})
    def test_15_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'evidence.json';R._atomic_new(p,{'x':1})
            with self.assertRaises(ValueError):R._atomic_new(p,{'x':2})
    def test_16_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'x';p.write_bytes(b'abc')
            self.assertEqual(R.digest(p),hashlib.sha256(b'abc').hexdigest())
    def test_17_source_requires_evidence(self):
        with patch.object(R.L,'verify',return_value={}),patch.object(R.E,'offline_verify',return_value={'checked':1}):
            with self.assertRaises(ValueError):R._source('lab','r','a','b')
    def test_18_network_only(self):
        with patch.object(R,'exec_checked',side_effect=['{"prooflayer-phase87-disposable_p87-internal":{}}','true']):
            self.assertEqual(R.source_network(),'prooflayer-phase87-disposable_p87-internal')
    def test_19_network_refuse_extra(self):
        with patch.object(R,'exec_checked',return_value='{"prooflayer-phase87-disposable_p87-internal":{},"other":{}}'):
            with self.assertRaises(ValueError):R.source_network()
    def test_20_network_not_internal(self):
        with patch.object(R,'exec_checked',side_effect=['{"prooflayer-phase87-disposable_p87-internal":{}}','false']):
            with self.assertRaises(ValueError):R.source_network()
    def test_21_tls_staging_excludes_ca_key(self):
        with tempfile.TemporaryDirectory() as d:
            base=pathlib.Path(d);(base/'lab/tls').mkdir(parents=True)
            for f in ['ca.crt','ca.key','observer.crt','observer.key']:(base/'lab/tls'/f).write_bytes(b'fake')
            stage=R._stage_tls(base/'lab',base)
            self.assertFalse((stage/'ca.key').exists())
    def test_22_snap_refuses_existing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):R.snapshot('l','r','a','b',d)
    def test_23_restore_refuses_missing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):R.restore(d)
    def test_24_restored_name_gate(self):
        with self.assertRaises(ValueError):R._restored_get('etcd-a','key')
    def test_25_restored_value_matches(self):
        key='/prooflayer/disposable/phase90/test'
        doc={'header':{'cluster_id':123},'kvs':[{'key':base64.b64encode(key.encode()).decode(),'value':base64.b64encode(b'hello').decode()}]}
        with patch.object(R,'exec_checked',return_value=json.dumps(doc)):
            header,sha=R._restored_get('prooflayer-phase92-restore-'+'a'*16,key)
            self.assertEqual(sha,hashlib.sha256(b'hello').hexdigest());self.assertEqual(header['cluster_id'],123)
    def test_26_restored_bad_value(self):
        with patch.object(R,'exec_checked',return_value='{"header":{},"kvs":[]}'):
            with self.assertRaises(ValueError):R._restored_get('prooflayer-phase92-restore-'+'a'*16,'k')
    def test_27_no_source_stop(self):
        import inspect
        source=inspect.getsource(R)
        self.assertNotIn("['stop'",source);self.assertNotIn("['down'",source)
    def test_28_no_host_ports(self):
        import inspect
        source=inspect.getsource(R.restore)
        self.assertNotIn("'--publish'",source);self.assertNotIn("'--privileged'",source)
    def test_29_new_tls(self):
        with tempfile.TemporaryDirectory() as d:
            t=R._restore_tls(pathlib.Path(d))
            self.assertTrue((t/'restore-a.crt').exists())
            self.assertFalse((t/'ca.key').exists())
    def test_30_cli_validate(self):
        x=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase92-restore.py'),'validate'],capture_output=True,text=True)
        self.assertEqual(x.returncode,0,x.stderr)
    def test_31_cli_rehearse(self):
        x=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase92-restore.py'),'rehearse','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(x.returncode,0,x.stderr)
    def test_32_cli_ack(self):
        x=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase92-restore.py'),'restore','--workspace','missing'],capture_output=True,text=True)
        self.assertNotEqual(x.returncode,0)
    def test_33_old_phase(self):self.assertTrue((ROOT/'milestones/phase91/evidence.py').is_file())
    def test_34_old_phase90(self):self.assertTrue((ROOT/'milestones/phase90/integrity.py').is_file())
    def test_35_no_source_modifications(self):
        import inspect
        source=inspect.getsource(R.snapshot)
        self.assertNotIn('compose up',source);self.assertNotIn('compose stop',source)
    def test_36_snapshot_needs_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(R,'_source',side_effect=ValueError('missing')):
                with self.assertRaises(ValueError):R.snapshot('a','b','c','d',pathlib.Path(d)/'out')

if __name__=='__main__':unittest.main()
