import hashlib,json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase93 import portability as M
from milestones.phase92 import restore as P
ROOT=pathlib.Path(__file__).resolve().parents[1]

def fixture(base):
    s=base/'old-phase92';s.mkdir()
    payload=b'etcd snapshot 92'*100
    (s/'snapshot.db').write_bytes(payload)
    checksum=hashlib.sha256(payload).hexdigest()
    k='/prooflayer/disposable/phase90/example';v='f'*64
    snap={'schema':P.SCHEMA,'stage':'snapshot','snapshot_sha256':checksum,
        'snapshot_size':len(payload),'source_cluster_id':111,
        'disposable_key':k,'test_value_sha256':v,'image':'example'}
    verified={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS',
        'snapshot_sha256':checksum,'source_cluster_id':111,
        'restored_cluster_id':222,'disposable_key':k,'test_value_sha256':v}
    restored={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':checksum}
    for n,obj in [('snapshot-evidence.json',snap),('verification-evidence.json',verified),('restore-evidence.json',restored)]:
        (s/n).write_text(json.dumps(obj),encoding='utf-8')
    return s,snap

class Phase93Tests(unittest.TestCase):
    def test_01_scope(self):self.assertFalse(M.policy()['off_host_independence_proven'])
    def test_02_production_blocked(self):self.assertEqual(M.policy()['production'],'BLOCKED')
    def test_03_no_source_mutation(self):self.assertFalse(M.policy()['source_cluster_modified_by_phase93'])
    def test_04_no_phase92_mutation(self):self.assertFalse(M.policy()['phase92_workspace_modified_by_phase93'])
    def test_05_no_fencing(self):self.assertFalse(M.policy()['external_fencing_executed'])
    def test_06_no_rpo(self):self.assertEqual(M.policy()['rpo'],'NOT_PROVEN')
    def test_07_no_rto(self):self.assertEqual(M.policy()['rto'],'NOT_PROVEN')
    def test_08_dry(self):self.assertFalse(M.dry_run()['writes_to_source_cluster'])
    def test_09_dry_no_cleanup(self):self.assertFalse(M.dry_run()['automatic_cleanup'])
    def test_10_transfer(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy'
            e=M.transfer(s,d);self.assertEqual(e['snapshot_sha256'],x['snapshot_sha256'])
            self.assertTrue((d/'snapshot.db').is_file())
    def test_11_source_retained(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);M.transfer(s,p/'new-copy')
            self.assertTrue((s/'snapshot.db').exists())
    def test_12_digest(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            self.assertEqual(M.inspect_transfer(d)['snapshot_sha256'],x['snapshot_sha256'])
    def test_13_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            with self.assertRaises(ValueError):M.transfer(s,d)
    def test_14_nested_destination(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p)
            with self.assertRaises(ValueError):M.transfer(s,s/'nested')
    def test_15_bad_source(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)
            with self.assertRaises(ValueError):M.transfer(p/'missing',p/'dest')
    def test_16_missing_source_snapshot(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);(s/'snapshot.db').unlink()
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_17_changed_source_snapshot(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);(s/'snapshot.db').write_bytes(b'changed')
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_18_phase92_verification_required(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);(s/'verification-evidence.json').unlink()
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_19_reject_wrong_phase92_verdict(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);f=s/'verification-evidence.json';obj=P.load(f);obj['status']='FAILED';f.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_20_reject_wrong_phase92_value(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);f=s/'verification-evidence.json';obj=P.load(f);obj['test_value_sha256']='0'*64;f.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_21_reject_wrong_source_cluster(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);f=s/'verification-evidence.json';obj=P.load(f);obj['source_cluster_id']=33;f.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):M.transfer(s,p/'dest')
    def test_22_transfer_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d);(d/'snapshot.db').write_bytes(b'tampered')
            with self.assertRaises(ValueError):M.inspect_transfer(d)
    def test_23_metadata_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            (d/'snapshot-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):M.inspect_transfer(d)
    def test_24_ledger_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            f=d/'transfer-evidence.json';j=P.load(f);j['snapshot_sha256']='a'*64;f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M.inspect_transfer(d)
    def test_25_new_restore_call(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            with patch.object(M.P,'restore',return_value={'source_snapshot_sha256':x['snapshot_sha256']}) as f:
                self.assertEqual(M.restore_new(d)['source_snapshot_sha256'],x['snapshot_sha256'])
                f.assert_called_once_with(d.resolve())
    def test_26_refuse_restore_repeat(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            (d/'restore-root').mkdir()
            with self.assertRaises(ValueError):M.restore_new(d)
    def test_27_verify_live(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            # Phase92's second restore publishes its own independent evidence.
            v={'snapshot_sha256':x['snapshot_sha256'],'test_value_sha256':x['test_value_sha256'],
               'disposable_key':x['disposable_key'],'source_cluster_id':111,
               'restored_cluster_id':333,'restored_container':'prooflayer-phase92-restore-'+'a'*16}
            (d/'verification-evidence.json').write_text(json.dumps(v))
            with patch.object(M.P,'verify_live',return_value=v):
                e=M.verify_new(d)
            self.assertEqual(e['new_restored_cluster_id'],333)
    def test_28_verify_live_reject_wrong_hash(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            v={'snapshot_sha256':x['snapshot_sha256'],'test_value_sha256':'0'*64,
               'disposable_key':x['disposable_key'],'restored_cluster_id':333}
            with patch.object(M.P,'verify_live',return_value=v):
                with self.assertRaises(ValueError):M.verify_new(d)
    def test_37_reject_prior_restored_cluster_id(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            v={'snapshot_sha256':x['snapshot_sha256'],'test_value_sha256':x['test_value_sha256'],
               'disposable_key':x['disposable_key'],'source_cluster_id':111,
               'restored_cluster_id':222,'restored_container':'prooflayer-phase92-restore-'+'b'*16}
            with patch.object(M.P,'verify_live',return_value=v):
                with self.assertRaises(ValueError):M.verify_new(d)
    def test_38_reject_reused_prior_restored_container(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p)
            f=s/'verification-evidence.json';j=P.load(f);j['restored_container']='prooflayer-phase92-restore-'+'a'*16;f.write_text(json.dumps(j))
            d=p/'new-copy';M.transfer(s,d)
            v={'snapshot_sha256':x['snapshot_sha256'],'test_value_sha256':x['test_value_sha256'],
               'disposable_key':x['disposable_key'],'source_cluster_id':111,
               'restored_cluster_id':333,'restored_container':'prooflayer-phase92-restore-'+'a'*16}
            with patch.object(M.P,'verify_live',return_value=v):
                with self.assertRaises(ValueError):M.verify_new(d)
    def test_29_no_new_source_snapshot(self):
        import inspect
        self.assertNotIn('snapshot save',inspect.getsource(M))
    def test_30_cli_validate(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase93-portability.py'),'validate'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_31_cli_rehearse(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase93-portability.py'),'rehearse','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_32_cli_ack(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase93-portability.py'),'transfer','--source-workspace','abc','--destination','def'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_33_cli_recover_ack(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase93-portability.py'),'restore','--destination','abc'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_34_source_copy_metadata(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d)
            self.assertEqual((s/'snapshot-evidence.json').read_bytes(),(d/'snapshot-evidence.json').read_bytes())
    def test_35_does_not_copy_credentials(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);(s/'observer-tls').mkdir();(s/'observer-tls'/'observer.key').write_text('SECRET')
            d=p/'new-copy';M.transfer(s,d)
            self.assertFalse((d/'observer-tls').exists())
    def test_36_verification_keeps_source(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,x=fixture(p);d=p/'new-copy';M.transfer(s,d);M.inspect_transfer(d)
            self.assertTrue((s/'verification-evidence.json').exists())

if __name__=='__main__':unittest.main()
