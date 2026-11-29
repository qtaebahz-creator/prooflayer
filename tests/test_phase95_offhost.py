"""Safety, integrity and CLI tests; no live Docker or off-host claims."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase95 import offhost as M
from milestones.phase92 import restore as P
from milestones.phase94 import audit as A
from test_phase94_audit import fixture
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase95-offhost.py'

def setup(p):
    s,d=fixture(p)
    a=p/'audit.json';A.write_report(s,d,a)
    return s,d,a

def exported(p):
    s,d,a=setup(p);dest=p/'external-copy'
    M.export(s,d,a,dest)
    return s,d,a,dest

def retrieved(p):
    s,d,a,e=exported(p)
    r=p/'recovery-workspace';M.retrieve(e,r)
    return s,d,a,e,r

def cli(*args):
    return subprocess.run([sys.executable,str(SCRIPT),*args],capture_output=True,text=True,cwd=ROOT)

class Phase95Tests(unittest.TestCase):
    def test_01_policy_production_blocked(self):self.assertEqual(M.policy()['production'],'BLOCKED')
    def test_02_offhost_not_proven(self):self.assertEqual(M.policy()['off_host'],'NOT_PROVEN')
    def test_03_dr_not_ready(self):self.assertFalse(M.policy()['dr_ready'])
    def test_04_no_fencing(self):self.assertFalse(M.policy()['fencing_executed'])
    def test_05_no_rto(self):self.assertEqual(M.policy()['rto'],'NOT_PROVEN')
    def test_06_no_rpo(self):self.assertEqual(M.policy()['rpo'],'NOT_PROVEN')
    def test_07_no_cleanup(self):self.assertFalse(M.policy()['automatic_cleanup'])
    def test_08_rehearse(self):self.assertEqual(M.rehearse()['status'],'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED')
    def test_09_seal_change(self):
        obj={'x':1};v=M.seal(obj);self.assertNotEqual(v,M.seal({'x':2}))
    def test_10_export(self):
        with tempfile.TemporaryDirectory() as t:
            s,d,a,e=exported(pathlib.Path(t));self.assertEqual(M.verify_export(e)['snapshot_sha256'],P.digest(s/'snapshot.db'))
    def test_11_export_sensitive_value_not_exposed(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e=exported(pathlib.Path(t));self.assertNotIn('/prooflayer/disposable/phase90/abc',json.dumps(P.load(e/'phase95-export-manifest.json')))
    def test_12_export_does_not_change_source(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p);before=P.digest(d/'snapshot.db');M.export(s,d,a,p/'out');self.assertEqual(before,P.digest(d/'snapshot.db'))
    def test_13_export_refuses_existing_dest(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a,e=exported(p)
            with self.assertRaises(ValueError):M.export(s,d,a,e)
    def test_14_export_refuses_nested_source(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p)
            with self.assertRaises(ValueError):M.export(s,d,a,d/'nested')
    def test_15_export_refuses_phase92_nesting(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p)
            with self.assertRaises(ValueError):M.export(s,d,a,s/'nested')
    def test_16_missing_audit(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p);a.unlink()
            with self.assertRaises(ValueError):M.export(s,d,a,p/'export')
    def test_17_modified_audit(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p);j=P.load(a);j['production']='READY';a.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M.export(s,d,a,p/'export')
    def test_18_source_changed(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d,a=setup(p);(d/'snapshot.db').write_bytes(b'changed')
            with self.assertRaises(ValueError):M.export(s,d,a,p/'export')
    def test_19_export_digest_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e=exported(pathlib.Path(t));(e/'snapshot.db').write_bytes(b'tamper')
            with self.assertRaises(ValueError):M.verify_export(e)
    def test_20_export_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e=exported(pathlib.Path(t));f=e/'phase95-export-manifest.json';j=P.load(f);j['off_host']='VERIFIED';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M.verify_export(e)
    def test_21_export_metadata_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e=exported(pathlib.Path(t));(e/'snapshot-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):M.verify_export(e)
    def test_22_retrieve(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));self.assertEqual(P.digest(e/'snapshot.db'),P.digest(r/'snapshot.db'))
    def test_23_retrieve_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t))
            with self.assertRaises(ValueError):M.retrieve(e,r)
    def test_24_retrieve_rejects_corruption(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));(r/'snapshot.db').write_bytes(b'changed')
            with self.assertRaises(ValueError):M._retrieve_verified(r)
    def test_25_retrieve_rejects_receipt_change(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));f=r/'phase95-retrieval-evidence.json';j=P.load(f);j['status']='PASS';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M._retrieve_verified(r)
    def test_26_restore_delegates_to_isolated_phase92(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t))
            with patch.object(P,'restore',return_value={'stage':'restored_started'}) as m:
                self.assertEqual(M.restore(r)['stage'],'restored_started');m.assert_called_once_with(r.resolve())
    def test_27_restore_aborts_corrupted_retrieval(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));(r/'snapshot.db').write_bytes(b'bad')
            with patch.object(P,'restore') as m:
                with self.assertRaises(ValueError):M.restore(r)
                m.assert_not_called()
    def test_28_verify_live_mock(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));j=M.verify_export(e)
            v={'status':'PASS','snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],
               'source_cluster_id':123,'restored_cluster_id':1111,'restored_container':'unique-new-container'}
            with patch.object(P,'verify_live',return_value=v):
                self.assertEqual(M.verify_live(r)['status'],'RETRIEVED_ISOLATED_RESTORE_VERIFIED')
    def test_29_verify_rejects_prior_cluster(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));j=M.verify_export(e)
            v={'snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],
               'source_cluster_id':123,'restored_cluster_id':789,'restored_container':'unique'}
            with patch.object(P,'verify_live',return_value=v):
                with self.assertRaises(ValueError):M.verify_live(r)
    def test_30_readiness_no_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e=exported(pathlib.Path(t));r=M.readiness(e);self.assertFalse(r['dr_ready']);self.assertFalse(r['restoration_evidence_verified'])
    def test_31_readiness_with_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));j=M.verify_export(e)
            v={'status':'PASS','snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],
               'source_cluster_id':123,'restored_cluster_id':1111,'restored_container':'unique-new-container'}
            with patch.object(P,'verify_live',return_value=v):M.verify_live(r)
            self.assertTrue(M.readiness(e,r)['restoration_evidence_verified'])
            self.assertFalse(M.readiness(e,r)['dr_ready'])
    def test_32_readiness_rejects_changed_evidence(self):
        with tempfile.TemporaryDirectory() as t:
            *_,e,r=retrieved(pathlib.Path(t));(r/'phase95-verification-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):M.readiness(e,r)
    def test_33_cli_validate(self):self.assertIn('OFFLINE_POLICY_PASS',cli('validate').stdout)
    def test_34_cli_rehearse_ack(self):self.assertNotEqual(cli('rehearse').returncode,0)
    def test_35_cli_rehearse(self):self.assertIn('OFFLINE_REHEARSAL_PASS',cli('rehearse','--ack-disposable').stdout)
    def test_36_cli_export_ack(self):self.assertNotEqual(cli('export','--phase92-workspace','x','--phase93-workspace','x','--phase94-report','x','--destination','x').returncode,0)
    def test_37_cli_restore_ack(self):self.assertNotEqual(cli('restore','--recovery-workspace','x').returncode,0)
    def test_38_cli_verify_ack(self):self.assertNotEqual(cli('verify-live','--recovery-workspace','x').returncode,0)
    def test_39_no_docker_or_delete(self):
        src=(ROOT/'milestones/phase95'/'offhost.py').read_text()
        self.assertNotIn('docker compose down',src)
        self.assertNotIn('unlink(',src)
        self.assertNotIn('rmtree(',src)
    def test_40_prior_phase_kept(self):self.assertTrue((ROOT/'milestones/phase94'/'audit.py').exists())

if __name__=='__main__':unittest.main()
