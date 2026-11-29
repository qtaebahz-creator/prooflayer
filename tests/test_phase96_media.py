"""Phase96 safety and integrity tests; no Docker and no real external storage."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase96 import offhost_evidence as M
from milestones.phase95 import offhost as O
from milestones.phase92 import restore as P
from test_phase95_offhost import exported
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase96-media.py'

def fixture(p):
    *_,e=exported(p)
    media=p/'removable-media'
    M.stage(e,media,'operator-selected test media')
    return e,media

def recovered(p):
    e,media=fixture(p)
    dest=p/'recovery'
    M.retrieve(media,dest)
    return e,media,dest

def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,text=True,capture_output=True)

class Phase96Tests(unittest.TestCase):
    def test_01_production_block(self):self.assertEqual(M.policy()['production'],'BLOCKED')
    def test_02_offhost_unproven(self):self.assertEqual(M.policy()['off_host'],'NOT_PROVEN')
    def test_03_storage_unproven(self):self.assertEqual(M.policy()['storage_independence'],'NOT_PROVEN')
    def test_04_no_fencing(self):self.assertFalse(M.policy()['external_fencing_executed'])
    def test_05_no_auto_cleanup(self):self.assertFalse(M.policy()['automatic_cleanup'])
    def test_06_no_encryption_claim(self):self.assertFalse(M.policy()['encryption_supplied_by_tool'])
    def test_07_no_dr(self):self.assertFalse(M.policy()['dr_ready'])
    def test_08_stage(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));self.assertEqual(M.verify_media(m)['snapshot_sha256'],P.digest(e/'snapshot.db'))
    def test_09_stage_source_unchanged(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);*_,e=exported(p);before=P.digest(e/'snapshot.db');M.stage(e,p/'medium','USB test');self.assertEqual(P.digest(e/'snapshot.db'),before)
    def test_10_stage_reject_existing(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):M.stage(e,m,'USB test')
    def test_11_stage_reject_nested(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);*_,e=exported(p)
            with self.assertRaises(ValueError):M.stage(e,e/'media','USB test')
    def test_12_stage_reject_parent(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);*_,e=exported(p)
            with self.assertRaises(ValueError):M.stage(e,p.parent,'USB test')
    def test_13_description_required(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);*_,e=exported(p)
            with self.assertRaises(ValueError):M.stage(e,p/'new','')
    def test_14_description_not_attestation(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));self.assertFalse(M.verify_media(m)['media_description_verified'])
    def test_15_media_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));f=m/'phase96-media-manifest.json';j=P.load(f);j['off_host']='PROVEN';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M.verify_media(m)
    def test_16_snapshot_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));(m/'snapshot.db').write_bytes(b'bad')
            with self.assertRaises(ValueError):M.verify_media(m)
    def test_17_metadata_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));(m/'snapshot-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):M.verify_media(m)
    def test_18_verify_original(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));self.assertEqual(M.verify_media(m,True)['status'],'MEDIA_COPY_VERIFIED_IN_THIS_SESSION')
    def test_19_original_changed(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));(e/'snapshot.db').write_bytes(b'tamper')
            with self.assertRaises(ValueError):M.verify_media(m,True)
    def test_20_verify_without_original(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));(e/'snapshot.db').unlink();self.assertIsNotNone(M.verify_media(m))
    def test_21_retrieve(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));self.assertEqual(P.digest(m/'snapshot.db'),P.digest(r/'snapshot.db'))
    def test_22_retrieve_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t))
            with self.assertRaises(ValueError):M.retrieve(m,r)
    def test_23_retrieve_reject_corrupt_media(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));(m/'snapshot.db').write_bytes(b'bad')
            with self.assertRaises(ValueError):M.retrieve(m,pathlib.Path(t)/'recovery')
    def test_24_recovery_receipt_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));f=r/'phase96-retrieval-evidence.json';j=P.load(f);j['snapshot_sha256']='0'*64;f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):M._verified_recovery(r)
    def test_25_retrieval_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));(r/'snapshot.db').write_bytes(b'bad')
            with self.assertRaises(ValueError):M._verified_recovery(r)
    def test_26_detached_media_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));m.rename(pathlib.Path(t)/'detached');self.assertEqual(M._verified_recovery(r)[1]['snapshot_sha256'],P.digest(r/'snapshot.db'))
    def test_27_restore_scoped(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t))
            with patch.object(M.P,'restore',return_value={'status':'restored_started'}) as fake:
                self.assertEqual(M.restore(r)['status'],'restored_started');fake.assert_called_once_with(r.resolve(strict=True))
    def test_28_restore_rejects_corrupt(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));(r/'snapshot.db').write_bytes(b'bad')
            with patch.object(M.P,'restore') as fake:
                with self.assertRaises(ValueError):M.restore(r)
                fake.assert_not_called()
    def test_29_live_mock(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));j=M.verify_media(m)
            result={'snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],'restored_cluster_id':12345,'restored_container':'prooflayer-phase92-restore-aaaaaaaaaaaaaaaa'}
            with patch.object(M.P,'verify_live',return_value=result):
                v=M.verify_live(r)
                self.assertEqual(v['status'],'ISOLATED_MEDIA_RESTORE_KEY_VERIFIED_LIVE')
    def test_30_live_prior_cluster_refused(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));j=M.verify_media(m)
            result={'snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],'restored_cluster_id':j['source_cluster_id'],'restored_container':'x'}
            with patch.object(M.P,'verify_live',return_value=result):
                with self.assertRaises(ValueError):M.verify_live(r)
    def test_31_readiness_no_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            e,m=fixture(pathlib.Path(t));self.assertFalse(M.readiness(m)['dr_ready'])
    def test_32_readiness_recovery(self):
        with tempfile.TemporaryDirectory() as t:
            e,m,r=recovered(pathlib.Path(t));j=M.verify_media(m)
            result={'snapshot_sha256':j['snapshot_sha256'],'test_value_sha256':j['test_value_sha256'],'restored_cluster_id':12345,'restored_container':'prooflayer-phase92-restore-aaaaaaaaaaaaaaaa'}
            with patch.object(M.P,'verify_live',return_value=result):M.verify_live(r)
            self.assertTrue(M.readiness(m,r)['restore_evidence_verified']);self.assertFalse(M.readiness(m,r)['dr_ready'])
    def test_33_rehearse(self):self.assertEqual(M.rehearse()['status'],'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED')
    def test_34_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
    def test_35_cli_rehearse(self):self.assertEqual(cli('rehearse','--ack-disposable').returncode,0)
    def test_36_cli_ack(self):self.assertNotEqual(cli('stage','--source-export','foo','--media-directory','bar','--media-description','USB').returncode,0)
    def test_37_cli_restore_ack(self):self.assertNotEqual(cli('restore','--recovery-workspace','x').returncode,0)
    def test_38_no_mutating_source_commands(self):
        src=(ROOT/'milestones/phase96'/'offhost_evidence.py').read_text()
        for bad in ('docker compose down','docker volume prune','shutil.rmtree','os.remove('):self.assertNotIn(bad,src)
    def test_39_phase95_retained(self):self.assertTrue((ROOT/'milestones/phase95'/'offhost.py').exists())
    def test_40_no_independent_proof_even_usb(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);*_,e=exported(p);m=p/'usb';M.stage(e,m,'USB physically separate')
            self.assertEqual(M.readiness(m)['off_host'],'NOT_PROVEN')
