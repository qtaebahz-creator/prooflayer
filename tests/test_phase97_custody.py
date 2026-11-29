"""Phase97 offline challenge and custody checks, no Docker or external network."""
import json,pathlib,subprocess,sys,tempfile,unittest
from milestones.phase97 import custody as C
from milestones.phase92 import restore as P
from test_phase96_media import fixture
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase97-custody.py'
def cli(*a):return subprocess.run([sys.executable,str(SCRIPT),*map(str,a)],cwd=ROOT,capture_output=True,text=True)
def setup(p):
    _,media=fixture(p);challenge=p/'challenge.json';receipt=p/'receipt.json'
    C.prepare(media,challenge)
    C.receive(media,challenge,receipt,'local Windows reader','USB on local host, no independent proof')
    return media,challenge,receipt
class Phase97Tests(unittest.TestCase):
    def test_01_blocked(self):self.assertEqual(C.policy()['production'],'BLOCKED')
    def test_02_offhost(self):self.assertEqual(C.policy()['off_host'],'NOT_PROVEN')
    def test_03_no_encryption(self):self.assertEqual(C.policy()['encryption_at_rest'],'NOT_PROVEN')
    def test_04_no_attestation(self):self.assertEqual(C.policy()['independent_attestation'],'NOT_PROVEN')
    def test_05_no_dr(self):self.assertFalse(C.policy()['dr_ready'])
    def test_06_no_docker(self):self.assertFalse(C.policy()['docker_called'])
    def test_07_no_delete(self):self.assertFalse(C.policy()['deletion_performed'])
    def test_08_challenge(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);c=C.prepare(m,p/'c.json');self.assertEqual(len(c['challenge_nonce']),64)
    def test_09_chain(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));self.assertEqual(C.audit(m,c,r)['status'],'CUSTODY_READBACK_AND_LOCAL_CHAIN_VERIFIED_NOT_EXTERNAL_ATTESTATION')
    def test_10_source_unchanged(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);h=P.digest(m/'snapshot.db');C.prepare(m,p/'c.json');self.assertEqual(P.digest(m/'snapshot.db'),h)
    def test_11_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);C.prepare(m,p/'c.json')
            with self.assertRaises(ValueError):C.prepare(m,p/'c.json')
    def test_12_no_report_inside_media(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p)
            with self.assertRaises(ValueError):C.prepare(m,m/'challenge.json')
    def test_13_manifest_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));f=m/'phase96-media-manifest.json';j=P.load(f);j['off_host']='PROVEN';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):C.audit(m,c,r)
    def test_14_snapshot_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));(m/'snapshot.db').write_bytes(b'bad')
            with self.assertRaises(ValueError):C.audit(m,c,r)
    def test_15_metadata_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));(m/'snapshot-evidence.json').write_bytes(b'bad')
            with self.assertRaises(ValueError):C.audit(m,c,r)
    def test_16_challenge_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));j=P.load(c);j['challenge_nonce']='1'*64;c.write_text(json.dumps(j))
            with self.assertRaises(ValueError):C.audit(m,c,r)
    def test_17_receipt_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));j=P.load(r);j['receiver_verified_as_independent']=True;r.write_text(json.dumps(j))
            with self.assertRaises(ValueError):C.audit(m,c,r)
    def test_18_nonce_mismatch(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r=setup(p);old=P.load(r);ch=p/'newchallenge.json';C.prepare(m,ch)
            with self.assertRaises(ValueError):C.audit(m,ch,r)
    def test_19_receiver_required(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);c=p/'c.json';C.prepare(m,c)
            with self.assertRaises(ValueError):C.receive(m,c,p/'r.json','','USB')
    def test_20_observation_required(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);c=p/'c.json';C.prepare(m,c)
            with self.assertRaises(ValueError):C.receive(m,c,p/'r.json','reader','')
    def test_21_receipt_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t))
            with self.assertRaises(ValueError):C.receive(m,c,r,'reader','USB here')
    def test_22_audit_report(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r=setup(p);v=C.audit(m,c,r,p/'custody-audit-output.json');self.assertEqual(P.load(p/'custody-audit-output.json')['seal_sha256'],v['seal_sha256'])
    def test_23_audit_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r=setup(p);C.audit(m,c,r,p/'custody-audit-output.json')
            with self.assertRaises(ValueError):C.audit(m,c,r,p/'custody-audit-output.json')
    def test_24_portable_directory(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r=setup(p);m.rename(p/'moved')
            self.assertEqual(C.audit(p/'moved',c,r)['off_host'],'NOT_PROVEN')
    def test_25_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
    def test_26_cli_rehearse(self):self.assertEqual(cli('rehearse').returncode,0)
    def test_27_cli_ack(self):self.assertNotEqual(cli('prepare','--media-directory','x','--challenge','y').returncode,0)
    def test_28_cli_receive_ack(self):self.assertNotEqual(cli('receive','--media-directory','x','--challenge','y','--receipt','z','--receiver-label','reader','--storage-observation','usb').returncode,0)
    def test_29_cli_full_flow(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);_,m=fixture(p);c=p/'c.json';r=p/'r.json';a=p/'a.json'
            self.assertEqual(cli('prepare','--media-directory',m,'--challenge',c,'--ack-sensitive-snapshot').returncode,0)
            self.assertEqual(cli('inspect','--media-directory',m,'--challenge',c).returncode,0)
            self.assertEqual(cli('receive','--media-directory',m,'--challenge',c,'--receipt',r,'--receiver-label','receiver','--storage-observation','local USB','--ack-sensitive-snapshot').returncode,0)
            self.assertEqual(cli('audit','--media-directory',m,'--challenge',c,'--receipt',r,'--output',a).returncode,0)
    def test_30_report_no_secret_value(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r=setup(pathlib.Path(t));self.assertNotIn('sample_value',str(C.audit(m,c,r)))
    def test_31_prior_phases_preserved(self):self.assertTrue((ROOT/'milestones/phase96'/'offhost_evidence.py').exists())
    def test_32_no_unsafe_calls(self):
        s=(ROOT/'milestones/phase97'/'custody.py').read_text()
        for bad in ('subprocess.run','docker compose','shutil.rmtree','os.remove','requests.post'):
            self.assertNotIn(bad,s)
