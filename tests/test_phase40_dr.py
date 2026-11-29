import hashlib
import tempfile
from pathlib import Path
import unittest
from milestones.phase40.dr_checks import verify_archive,verify_integrity,evaluate_rpo_rto

class Phase40DrTests(unittest.TestCase):
    def test_valid_archive(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'snapshot.dump'
            data=b'PGDMP'+b'\0'*400
            p.write_bytes(data)
            self.assertEqual(verify_archive(p),hashlib.sha256(data).hexdigest())
    def test_corrupt_archive_header(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'bad.dump';p.write_bytes(b'WRONG'+b'\0'*400)
            with self.assertRaises(ValueError):verify_archive(p)
    def test_short_archive(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'short.dump';p.write_bytes(b'PGDMP')
            with self.assertRaises(ValueError):verify_archive(p)
    def test_missing_archive(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):verify_archive(Path(td)/'none')
    def test_digest(self):
        data=b'hello';digest=hashlib.sha256(data).hexdigest()
        self.assertTrue(verify_integrity(data,digest))
        self.assertFalse(verify_integrity(data+b'!',digest))
    def test_digest_format(self):
        self.assertFalse(verify_integrity(b'a','bad'))
        self.assertFalse(verify_integrity(b'a',None))
    def test_metrics(self):
        digest='0'*64
        result=evaluate_rpo_rto(3.745,1.293,digest)
        self.assertEqual(result['container_recovery_seconds'],3.745)
        self.assertEqual(result['production_rpo_rto'],'NOT_ESTABLISHED')
    def test_bad_metrics(self):
        for x,y,z in ((-1,0,'0'*64),(0,-1,'0'*64),(0,0,'X')):
            with self.assertRaises(ValueError):evaluate_rpo_rto(x,y,z)
    def test_candidate_gate_contains_fail_closed_markers(self):
        root=Path(__file__).resolve().parents[1]
        s=(root/'milestones/phase40/phase40_gate.py').read_text()
        for token in ('production_ready','--ack-disposable','--ack-local-scan',
                      'PHASE40_OFF_CONTAINER_ARCHIVE_AND_INTEGRITY',
                      'PHASE40_SCRATCH_DB_DESTROY_RESTORE_RLS'):
            self.assertIn(token,s)
    def test_runner_requires_disposable_mode(self):
        root=Path(__file__).resolve().parents[1]
        s=(root/'scripts/run-phase36-nginx-regression.py').read_text()
        self.assertIn('if args.phase40_dr_rehearsal:',s)
        self.assertIn("'dropdb','-U','phase21_admin',restore_name",s)
        self.assertIn('PHASE40_DR_METRICS',s)
        self.assertIn('args.phase40_nginx_sha256',s)

    def test_recovery_only_starts_existing_backend_and_proxy(self):
        root=Path(__file__).resolve().parents[1]
        script=(root/'scripts/run-phase36-nginx-regression.py').read_text(encoding='utf-8')
        self.assertIn("['docker', 'start', container_ids[service]]", script)
        self.assertIn("'Phase40 seed was not restarted'", script)
        self.assertNotIn("compose('start','backend','proxy',check=True)", script)
        self.assertIn("compose('stop', 'proxy', 'backend', check=True)", script)
