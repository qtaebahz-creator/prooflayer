"""Phase50 tests: crypto, truncation, frame attacks, immutable keys, fixture boundaries."""
import io,os,secrets,struct,tempfile,unittest
from pathlib import Path
from milestones.phase50.crypto import (MAGIC,CHUNK,InvalidArchive,encrypted_stream,decrypted_stream,
                            verify_archive,create_key,read_key)
ROOT=Path(__file__).resolve().parents[1]
RUNNER=ROOT/'scripts/run-phase50-backup.py'

class Phase50BackupTests(unittest.TestCase):
    def setUp(self):self.key=secrets.token_bytes(32)
    def encrypt(self,data,context=b'fixture'):
        output=io.BytesIO();meta=encrypted_stream(io.BytesIO(data),output,self.key,context)
        return output.getvalue(),meta
    def decrypt(self,data,key=None):
        output=io.BytesIO();meta=decrypted_stream(io.BytesIO(data),key or self.key,output)
        return output.getvalue(),meta
    def test_01_empty_roundtrip(self):
        arc,meta=self.encrypt(b'');self.assertEqual(self.decrypt(arc)[0],b'')
    def test_02_short_roundtrip(self):
        arc,_=self.encrypt(b'sample pg_dump');self.assertEqual(self.decrypt(arc)[0],b'sample pg_dump')
    def test_03_multi_frame_roundtrip(self):
        plain=secrets.token_bytes(CHUNK+179);arc,meta=self.encrypt(plain)
        self.assertEqual(self.decrypt(arc)[0],plain);self.assertEqual(meta['chunks'],2)
    def test_04_exact_chunk(self):
        arc,meta=self.encrypt(b'X'*CHUNK);self.assertEqual(meta['chunks'],1)
        self.assertEqual(self.decrypt(arc)[0],b'X'*CHUNK)
    def test_05_wrong_key_rejected(self):
        arc,_=self.encrypt(b'data')
        with self.assertRaises(InvalidArchive):self.decrypt(arc,secrets.token_bytes(32))
    def test_06_bitflip_rejected(self):
        arc,_=self.encrypt(b'data');arc=bytearray(arc);arc[-30]^=1
        with self.assertRaises(InvalidArchive):self.decrypt(arc)
    def test_07_truncation_rejected(self):
        arc,_=self.encrypt(b'data')
        for cut in (1,10,25,len(arc)-1):
            with self.subTest(cut=cut),self.assertRaises(InvalidArchive):self.decrypt(arc[:cut])
    def test_08_append_rejected(self):
        arc,_=self.encrypt(b'data')
        with self.assertRaisesRegex(InvalidArchive,'trailing'):self.decrypt(arc+b'BAD')
    def test_09_invalid_magic_rejected(self):
        arc,_=self.encrypt(b'data')
        with self.assertRaisesRegex(InvalidArchive,'format'):self.decrypt(b'X'+arc[1:])
    def test_10_frame_reordering_rejected(self):
        arc,_=self.encrypt(b'A'*(CHUNK+10));start=len(MAGIC)+2+len(b'fixture')+8
        arc=bytearray(arc);arc[start:start+4]=struct.pack('>I',1)
        with self.assertRaises(InvalidArchive):self.decrypt(arc)
    def test_11_header_tamper_rejected(self):
        arc,_=self.encrypt(b'data');arc=bytearray(arc);arc[len(MAGIC)+2]^=1
        with self.assertRaises(InvalidArchive):self.decrypt(arc)
    def test_12_invalid_key_size_rejected(self):
        with self.assertRaisesRegex(ValueError,'32'):encrypted_stream(io.BytesIO(b''),io.BytesIO(),b'123')
    def test_13_invalid_decryption_key_size_rejected(self):
        arc,_=self.encrypt(b'data')
        with self.assertRaisesRegex(InvalidArchive,'key size'):decrypted_stream(io.BytesIO(arc),b'123',io.BytesIO())
    def test_14_external_key_creation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'key.bin';create_key(p);self.assertEqual(len(read_key(p)),32)
    def test_15_key_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'key.bin';create_key(p);old=read_key(p)
            with self.assertRaises(FileExistsError):create_key(p)
            self.assertEqual(read_key(p),old)
    def test_16_invalid_key_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'key.bin';p.write_bytes(b'A'*20)
            with self.assertRaisesRegex(ValueError,'length'):read_key(p)
    def test_17_link_key_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'target';target.write_bytes(secrets.token_bytes(32));link=Path(d)/'link'
            try:link.symlink_to(target)
            except OSError:self.skipTest('symlink privilege unavailable')
            with self.assertRaisesRegex(ValueError,'linked'):read_key(link)
    def test_18_file_verification(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'archive';arc,meta=self.encrypt(b'abc');p.write_bytes(arc)
            self.assertEqual(verify_archive(p,self.key)['plaintext_sha256'],meta['plaintext_sha256'])
    def test_19_reject_extra_terminal_frame(self):
        arc,_=self.encrypt(b'abc')
        with self.assertRaises(InvalidArchive):self.decrypt(arc+arc)
    def test_20_no_plaintext_dumps_in_project(self):
        self.assertTrue(RUNNER.exists())
        s=RUNNER.read_text(encoding='utf-8')
        self.assertIn("archive=backup_dir/",s)
        self.assertIn("if archive.is_relative_to(ROOT)",s)
        self.assertIn("if backup_dir==key_file.parent",s)
        self.assertIn("'--network','none'",s)
    def test_21_requires_authentication_before_restore(self):
        s=RUNNER.read_text(encoding='utf-8')
        restore=s[s.index('def restore('):s.index('def main(')]
        self.assertLess(restore.index('verify_archive(path,key)'),restore.index('subprocess.Popen'))
    def test_22_production_stays_blocked(self):
        self.assertIn("'production':'BLOCKED'",RUNNER.read_text())
    def test_23_fail_closed_for_excessive_length(self):
        arc,_=self.encrypt(b'abc');arc=bytearray(arc)
        off=len(MAGIC)+2+len(b'fixture')+8+4
        arc[off:off+4]=struct.pack('>I',0xffffffff)
        with self.assertRaises(InvalidArchive):self.decrypt(arc)
    def test_24_missing_key_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):read_key(Path(d)/'missing')
    def test_25_context_bound(self):
        a,_=self.encrypt(b'xyz',b'context A');self.assertEqual(self.decrypt(a)[1]['context'],'context A')

if __name__=='__main__':unittest.main()
