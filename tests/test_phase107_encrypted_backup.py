import copy,hashlib,importlib.util,json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase107 import encrypted_backup as E

ROOT=pathlib.Path(__file__).resolve().parents[1]
CLI=ROOT/'scripts'/'run-phase107-encrypted-backup.py'
class Phase107Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.media=self.root/'media';self.media.mkdir()
        for n,b in [('snapshot.db',b'important snapshot'+b'A'*10007),('snapshot-evidence.json',b'{"hello":"world"}'),('phase96-media-manifest.json',b'{"media_path":"G:/"}')]:
            (self.media/n).write_bytes(b)
        self.sourcehash=E.P.digest(self.media/'snapshot.db')
        self.stub=patch.object(E.PH96,'verify_media',return_value={'snapshot_sha256':self.sourcehash})
        self.stub.start();self.addCleanup(self.stub.stop)
        self.package=self.root/'encrypted';self.passphrase='correct horse battery staple'
    def make(self):
        pin,_=E.create(self.media,self.package,self.passphrase);return pin
    def test_01_policy(self):
        self.assertFalse(E.policy()['dr_ready']);self.assertEqual(E.policy()['production'],'BLOCKED')
    def test_02_encryption(self):
        pin=self.make();self.assertEqual(len(pin),64);self.assertNotEqual((self.package/'snapshot.db.aesgcm').read_bytes()[:10],b'important ')
    def test_03_verify(self):
        pin=self.make();self.assertEqual(E.verify(self.package,pin,self.passphrase)['authenticated_file_count'],3)
    def test_04_source_unchanged(self):
        before={n:E.P.digest(self.media/n) for n in E.FILES};self.make();self.assertEqual(before,{n:E.P.digest(self.media/n) for n in E.FILES})
    def test_05_wrong_password(self):
        pin=self.make();self.assertRaises(ValueError,E.verify,self.package,pin,'wrong-password-here')
    def test_06_manifest_pin_required(self):
        self.make();self.assertRaises(ValueError,E.verify,self.package,'0'*64,self.passphrase)
    def test_07_invalid_pin(self):
        self.make();self.assertRaises(ValueError,E.verify,self.package,'placeholder',self.passphrase)
    def test_08_ciphertext_tamper(self):
        pin=self.make();p=self.package/'snapshot.db.aesgcm';d=bytearray(p.read_bytes());d[7]^=3;p.write_bytes(d);self.assertRaises(ValueError,E.verify,self.package,pin,self.passphrase)
    def test_09_manifest_tamper(self):
        pin=self.make();p=self.package/'phase107-encrypted-manifest.json';p.write_bytes(p.read_bytes()+b' ');self.assertRaises(ValueError,E.verify,self.package,pin,self.passphrase)
    def test_10_no_overwrite(self):
        self.make();self.assertRaises(ValueError,E.create,self.media,self.package,self.passphrase)
    def test_11_no_nested_source(self):
        self.assertRaises(ValueError,E.create,self.media,self.media/'encrypted',self.passphrase)
    def test_12_output_parent_missing(self):
        self.assertRaises(ValueError,E.create,self.media,self.root/'absent'/'encrypted',self.passphrase)
    def test_13_recover(self):
        pin=self.make();out=self.root/'recovered';r=E.recover(self.package,pin,self.passphrase,out)
        self.assertEqual(r['status'],'AUTHENTICATED_PLAINTEXT_RECOVERED_IN_DISPOSABLE_WORKSPACE')
        for n in E.FILES:self.assertEqual((out/n).read_bytes(),(self.media/n).read_bytes())
    def test_14_no_recover_with_wrong_password(self):
        pin=self.make();out=self.root/'recovered';self.assertRaises(ValueError,E.recover,self.package,pin,'wrong-password-here',out);self.assertFalse(out.exists())
    def test_15_no_recover_overwrite(self):
        pin=self.make();p=self.root/'workspace';p.mkdir();self.assertRaises(ValueError,E.recover,self.package,pin,self.passphrase,p)
    def test_16_no_recover_in_package(self):
        pin=self.make();self.assertRaises(ValueError,E.recover,self.package,pin,self.passphrase,self.package/'inside')
    def test_17_no_plaintext_verify(self):
        pin=self.make();before=set(self.package.iterdir());E.verify(self.package,pin,self.passphrase);self.assertEqual(before,set(self.package.iterdir()))
    def test_18_cipher_swap(self):
        pin=self.make();a=self.package/'snapshot.db.aesgcm';b=self.package/'snapshot-evidence.json.aesgcm';aa=a.read_bytes();bb=b.read_bytes();a.write_bytes(bb);b.write_bytes(aa);self.assertRaises(ValueError,E.verify,self.package,pin,self.passphrase)
    def test_19_passphrase_rule(self):
        self.assertRaises(ValueError,E._passphrase,'short')
    def test_20_cli_validate(self):
        p=subprocess.run([sys.executable,str(CLI),'validate'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_DOCKER',p.stdout)
    def test_21_cli_rehearse(self):
        p=subprocess.run([sys.executable,str(CLI),'rehearse'],capture_output=True,text=True);self.assertEqual(p.returncode,0);self.assertIn('NO_MUTATION',p.stdout)
    def test_22_cli_ack(self):
        p=subprocess.run([sys.executable,str(CLI),'encrypt','--media-directory',str(self.media),'--output',str(self.package)],capture_output=True,text=True);self.assertEqual(p.returncode,2);self.assertFalse(self.package.exists())
    def test_23_no_key_in_metadata(self):
        pin=self.make();m=(self.package/'phase107-encrypted-manifest.json').read_text();self.assertNotIn(self.passphrase,m);self.assertNotIn('private_key',m)
    def test_24_auth_context_changes(self):
        pin=self.make();m=json.loads((self.package/'phase107-encrypted-manifest.json').read_text());self.assertNotEqual(m['files']['snapshot.db']['nonce_hex'],m['files']['snapshot-evidence.json']['nonce_hex'])
    def test_25_readonly_snapshot(self):
        pin=self.make();self.assertTrue((self.media/'snapshot.db').exists());self.assertFalse((self.media/'snapshot.db.aesgcm').exists())
    def test_26_manifest_empty_reject(self):
        pin=self.make();p=self.package/'snapshot.db.aesgcm';p.write_bytes(b'');self.assertRaises(ValueError,E.verify,self.package,pin,self.passphrase)
    def test_27_recovery_receipt_no_secret(self):
        pin=self.make();out=self.root/'recovered';E.recover(self.package,pin,self.passphrase,out);self.assertNotIn(self.passphrase,(out/'phase107-decryption-receipt.json').read_text())
    def test_28_prev_phase_kept(self):
        self.assertTrue((ROOT/'milestones/phase106'/'remediation.py').is_file())
