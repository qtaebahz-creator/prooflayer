"""Phase98 cryptographic witness signature tests, no Docker, network or hardware claims."""
import json,pathlib,subprocess,sys,tempfile,unittest
from milestones.phase98 import attestation as A
from milestones.phase92 import restore as P
from test_phase97_custody import setup
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts'/'run-phase98-attestation.py'

def cli(*args):return subprocess.run([sys.executable,str(SCRIPT),*map(str,args)],cwd=ROOT,capture_output=True,text=True)

def fixture(p):
    m,c,r=setup(p)
    priv=p/'private.pem';pub=p/'public.pem';signed=p/'attestation.json'
    fp=A.keygen(priv,pub,'verylongpassword16')
    A.attest(m,c,r,priv,'verylongpassword16',signed,'isolated candidate witness','Operator description, not verified')
    return m,c,r,priv,pub,signed,fp

class Phase98Tests(unittest.TestCase):
    def test_01_valid_signing(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            self.assertTrue(A.verify(m,c,r,signed,pub,fp)['signature_validated'])
    def test_02_production_blocked(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));self.assertEqual(A.verify(m,c,r,signed,pub,fp)['production'],'BLOCKED')
    def test_03_no_independence(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));self.assertEqual(A.verify(m,c,r,signed,pub,fp)['storage_independence'],'NOT_PROVEN')
    def test_04_no_host_identity(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));self.assertEqual(A.verify(m,c,r,signed,pub,fp)['host_identity_attested'],'NOT_PROVEN')
    def test_05_no_encryption_claim(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));self.assertEqual(A.verify(m,c,r,signed,pub,fp)['encryption_at_rest'],'NOT_PROVEN')
    def test_06_password_length(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)
            with self.assertRaises(ValueError):A.keygen(p/'p',p/'u','short')
    def test_07_wrong_password(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            with self.assertRaises((ValueError,TypeError)):A.attest(m,c,r,priv,'wrong-password',pathlib.Path(t)/'signed2.json','witness','local test')
    def test_08_keygen_no_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);A.keygen(p/'p',p/'u','verylongpassword16')
            with self.assertRaises(ValueError):A.keygen(p/'p',p/'u','verylongpassword16')
    def test_09_fingerprint_required(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,'')
    def test_10_wrong_fingerprint(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,'0'*64)
    def test_11_modified_signature(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));j=P.load(signed);j['signature_ed25519_hex']='0'*128;signed.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp)
    def test_12_modified_signed_payload(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));j=P.load(signed);j['signed_payload']['witness_label_operator_supplied']='other';signed.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp)
    def test_13_modified_receipt(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));r.write_text('{}')
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp)
    def test_14_changed_snapshot(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));(m/'snapshot.db').write_bytes(b'bad')
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp)
    def test_15_changed_challenge(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));c.write_text('{}')
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp)
    def test_16_different_key(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r,priv,pub,signed,fp=fixture(p);other=A.keygen(p/'other-private',p/'other-public','anotherlongpassword16')
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,p/'other-public',other)
    def test_17_no_overwrite_attestation(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.attest(m,c,r,priv,'verylongpassword16',signed,'witness','local test')
    def test_18_no_overwrite_report(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r,priv,pub,signed,fp=fixture(p);A.verify(m,c,r,signed,pub,fp,p/'report.json')
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp,p/'report.json')
    def test_19_no_output_in_media(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.verify(m,c,r,signed,pub,fp,m/'bad.json')
    def test_20_report_generated(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r,priv,pub,signed,fp=fixture(p);A.verify(m,c,r,signed,pub,fp,p/'final.json')
            self.assertTrue(P.load(p/'final.json')['signature_validated'])
    def test_21_secret_not_in_report(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r,priv,pub,signed,fp=fixture(p);result=A.verify(m,c,r,signed,pub,fp)
            self.assertNotIn('verylongpassword16',str(result))
    def test_22_private_key_encrypted(self):
        with tempfile.TemporaryDirectory() as t:
            m,c,r,priv,pub,signed,fp=fixture(pathlib.Path(t));self.assertIn(b'ENCRYPTED PRIVATE KEY',priv.read_bytes())
    def test_23_original_preserved(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);m,c,r=setup(p);digest=P.digest(m/'snapshot.db');fp=A.keygen(p/'secret',p/'public','verylongpassword16')
            A.attest(m,c,r,p/'secret','verylongpassword16',p/'attest','witness','test scope')
            self.assertEqual(digest,P.digest(m/'snapshot.db'))
    def test_24_cli_validate(self):self.assertEqual(cli('validate').returncode,0)
    def test_25_cli_rehearse(self):self.assertEqual(cli('rehearse').returncode,0)
    def test_26_cli_requires_pin(self):self.assertNotEqual(cli('verify','--media-directory','x','--challenge','x','--receipt','x','--attestation','x','--public-key','x').returncode,0)
    def test_27_cli_requires_ack(self):self.assertNotEqual(cli('attest','--media-directory','x','--challenge','x','--receipt','x','--private-key','x','--output','x','--witness-label','witness','--environment-observation','local').returncode,0)
    def test_28_no_unsafe_calls(self):
        s=(ROOT/'milestones/phase98'/'attestation.py').read_text()
        for disallowed in ('subprocess.run','docker compose','requests.post','shutil.rmtree','os.system'):
            self.assertNotIn(disallowed,s)
    def test_29_phase97_retained(self):self.assertTrue((ROOT/'milestones/phase97'/'custody.py').is_file())
