"""Phase51 local recovery safety and integrity regression tests (no Docker)."""
from __future__ import annotations
import io, os, secrets, tempfile, unittest, importlib.util, types
from unittest.mock import patch
from pathlib import Path
from milestones.phase50.crypto import encrypted_stream, InvalidArchive, verify_archive
from milestones.phase51.dr import external_file,external_dir,sha256_file,verify_expected,verified_recovery_copy
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts/run-phase51-dr.py'

class TestPhase51DR(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.src=self.base/'source';self.dest=self.base/'recovery';self.keyfolder=self.base/'keys'
        for p in (self.src,self.dest,self.keyfolder):p.mkdir()
        self.key=secrets.token_bytes(32)
        self.archive=self.src/'prooflayer-phase50-disposable-test.p50enc'
        buffer=io.BytesIO();encrypted_stream(io.BytesIO(b'PGDMP'+b'valid-fixture'*100),buffer,self.key)
        self.archive.write_bytes(buffer.getvalue());self.digest=sha256_file(self.archive)
    def test_01_expected_valid(self):self.assertEqual(verify_expected(self.archive,self.digest,self.key)['context'],'prooflayer-phase50-disposable-pg-dump')
    def test_02_missing_hash(self):
        with self.assertRaises(ValueError):verify_expected(self.archive,'',self.key)
    def test_03_uppercase_hash(self):
        with self.assertRaises(ValueError):verify_expected(self.archive,self.digest.upper(),self.key)
    def test_04_wrong_hash(self):
        with self.assertRaises(ValueError):verify_expected(self.archive,'0'*64,self.key)
    def test_05_wrong_key(self):
        with self.assertRaises(InvalidArchive):verify_expected(self.archive,self.digest,secrets.token_bytes(32))
    def test_06_archive_bit_flip(self):
        data=bytearray(self.archive.read_bytes());data[-25]^=1;self.archive.write_bytes(data)
        with self.assertRaises(ValueError):verify_expected(self.archive,self.digest,self.key)
    def test_07_short_plaintext(self):
        b=io.BytesIO();encrypted_stream(io.BytesIO(b'bad'),b,self.key);self.archive.write_bytes(b.getvalue())
        with self.assertRaisesRegex(ValueError,'short'):verify_expected(self.archive,sha256_file(self.archive),self.key)
    def test_08_wrong_context(self):
        b=io.BytesIO();encrypted_stream(io.BytesIO(b'A'*100),b,self.key,b'other');self.archive.write_bytes(b.getvalue())
        with self.assertRaisesRegex(ValueError,'context'):verify_expected(self.archive,sha256_file(self.archive),self.key)
    def test_09_copy_success(self):
        target,meta=verified_recovery_copy(self.archive,self.dest,self.key,self.digest)
        self.assertTrue(target.is_file());self.assertEqual(sha256_file(target),self.digest)
        self.assertEqual(verify_archive(target,self.key)['plaintext_sha256'],meta['plaintext_sha256'])
    def test_10_copy_does_not_remove_source(self):
        target,_=verified_recovery_copy(self.archive,self.dest,self.key,self.digest)
        self.assertTrue(self.archive.exists());self.assertNotEqual(target,self.archive)
    def test_11_two_copies_no_overwrite(self):
        a,_=verified_recovery_copy(self.archive,self.dest,self.key,self.digest)
        b,_=verified_recovery_copy(self.archive,self.dest,self.key,self.digest)
        self.assertNotEqual(a,b)
    def test_12_no_copy_to_same_directory(self):
        with self.assertRaises(ValueError):verified_recovery_copy(self.archive,self.src,self.key,self.digest)
    def test_13_no_copy_with_bad_digest(self):
        with self.assertRaises(ValueError):verified_recovery_copy(self.archive,self.dest,self.key,'0'*64)
        self.assertEqual(list(self.dest.iterdir()),[])
    def test_14_external_file_reject_project(self):
        fixture=ROOT/'milestones/phase51'/'__init__.py'
        with self.assertRaises(ValueError):external_file(str(fixture),ROOT)
    def test_15_external_dir_reject_project(self):
        with self.assertRaises(ValueError):external_dir(str(ROOT/'milestones/phase51'),ROOT)
    def test_16_missing_recovery_dir(self):
        with self.assertRaises(ValueError):external_dir(str(self.base/'no'),ROOT)
    def test_17_fixture_archive_name(self):
        self.assertEqual(external_file(str(self.archive),ROOT,archive=True),self.archive)
    def test_18_reject_unrelated_archive_name(self):
        with self.assertRaises(ValueError):external_file(str(self._rename('database.sql')),ROOT,archive=True)
    def _rename(self,name):
        path=self.src/name;path.write_bytes(self.archive.read_bytes());return path
    def test_19_reject_symlink_archive(self):
        link=self.src/'prooflayer-phase50-disposable-linked.p50enc'
        try:link.symlink_to(self.archive)
        except OSError:self.skipTest('symlinks unavailable')
        with self.assertRaises(ValueError):external_file(str(link),ROOT,archive=True)
    def test_20_requires_explicit_acknowledgments(self):
        s=SCRIPT.read_text()
        self.assertIn('args.ack_disposable and args.ack_recovery_copy',s)
    def test_21_does_not_touch_original_volume(self):
        s=SCRIPT.read_text()
        self.assertIn("'prooflayer-p51-dr-'",s)
        self.assertIn("'--network','none'",(ROOT/'scripts/run-phase50-backup.py').read_text())
    def test_22_production_explicitly_blocked(self):
        s=SCRIPT.read_text();self.assertIn("'production':'BLOCKED'",s)
        self.assertIn("'ha':'NOT_TESTED'",s)
    def test_23_no_false_rpo_claim(self):
        s=SCRIPT.read_text();self.assertIn("'rpo_seconds':None",s)
        self.assertIn('archive_file_age_seconds',s)
    def test_24_rto_timed(self):
        s=SCRIPT.read_text();self.assertIn('time.monotonic()',s)
        self.assertIn('rto_seconds',s)
    def test_25_no_network_or_port_mapping(self):
        s=SCRIPT.read_text();self.assertIn('p50.start(container,volume',s)
        self.assertNotIn("'--publish'",s)


    def test_26_bootstrap_socket_not_accepted_as_final_ready(self):
        script=SCRIPT.read_text()
        self.assertIn("'-h', '127.0.0.1'",script)
        self.assertIn('wait_final_postgres(container)',script)

    def test_27_final_tcp_probe_retries_before_success(self):
        spec=importlib.util.spec_from_file_location('phase51_runner_test',SCRIPT)
        runner=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        statuses=[types.SimpleNamespace(returncode=n) for n in (1,2,0)]
        with patch.object(runner.subprocess,'run',side_effect=statuses) as probe, patch.object(runner.time,'sleep'):
            runner.wait_final_postgres('prooflayer-p51-dr-synthetic',timeout_seconds=10)
        self.assertEqual(probe.call_count,3)
        cmd=probe.call_args.args[0]
        self.assertEqual(cmd[:3],['docker','exec','prooflayer-p51-dr-synthetic'])
        self.assertIn('127.0.0.1',cmd)

    def test_28_final_tcp_probe_times_out_fail_closed(self):
        spec=importlib.util.spec_from_file_location('phase51_runner_test_timeout',SCRIPT)
        runner=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        with patch.object(runner.subprocess,'run') as probe:
            with self.assertRaisesRegex(RuntimeError,'TCP readiness timed out'):
                runner.wait_final_postgres('prooflayer-p51-dr-synthetic',timeout_seconds=-1)
        probe.assert_not_called()

if __name__=='__main__':unittest.main()
