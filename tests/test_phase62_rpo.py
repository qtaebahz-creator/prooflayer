"""Phase62 local safety and reconciliation checks. Does not fake Docker outcomes."""
import ast
import pathlib
import unittest
from milestones.phase62.rpo_metrics import reconcile_acknowledged

ROOT=pathlib.Path(__file__).resolve().parents[1]
RUNNER=(ROOT/'scripts/run-phase62-rpo.py').read_text(encoding='utf-8')
COMPOSE=(ROOT/'milestones/phase62/compose.yml').read_text(encoding='utf-8')
README=(ROOT/'milestones/phase62/PHASE62_README.md').read_text(encoding='utf-8')

class Phase62Tests(unittest.TestCase):
    def test_compiles(self):
        ast.parse(RUNNER)
        ast.parse((ROOT/'milestones/phase62/rpo_metrics.py').read_text())
    def test_reconcile_no_loss(self):
        r=reconcile_acknowledged({'a','b','c'},{'a','b'},{'a','b','c'})
        self.assertEqual(r['lost_acknowledged_rows'],0)
        self.assertEqual(r['loss_observation'],'NO_LOSS_OBSERVED_IN_THIS_TRIAL')
    def test_reconcile_loss_unverified(self):
        r=reconcile_acknowledged({'a','b','c'},{'a','b'},{'a','b'})
        self.assertEqual(r['lost_acknowledged_rows'],1)
        self.assertEqual(r['lost_unverified_rows'],1)
        self.assertEqual(r['loss_observation'],'OBSERVED_LOSS')
    def test_preverified_loss_is_blocked(self):
        with self.assertRaisesRegex(ValueError,'preverified'):
            reconcile_acknowledged({'a','b'},{'a'},{'b'})
    def test_unexpected_rows_are_blocked(self):
        with self.assertRaisesRegex(ValueError,'unexpected'):
            reconcile_acknowledged({'a'},{'a'},{'a','extra'})
    def test_verified_must_be_acknowledged(self):
        with self.assertRaisesRegex(ValueError,'verified IDs'):
            reconcile_acknowledged({'a'},{'x'},{'a'})
    def test_rpo_not_claimed(self):
        self.assertIn("'phase62_rpo_proven':'NOT_PROVEN'",RUNNER)
        self.assertIn("result['phase62_rpo_seconds']=None",RUNNER)
        self.assertIn("'rpo_seconds':None",RUNNER)
    def test_real_postgres_and_lsn(self):
        for value in ('pg_stat_replication','pg_current_wal_lsn()','replay_lsn','phase62_rpo_samples','sql_ids(standby)','reconcile_acknowledged'):
            self.assertIn(value,RUNNER)
    def test_no_standby_poll_after_unverified_commit(self):
        part=RUNNER.split("insert_ids(unverified_ids,'unverified')",1)[1].split("current_stage='forced_primary_failure'",1)[0]
        self.assertNotIn('sql_ids(standby)',part)
        self.assertNotIn('wait_query(standby',part)
    def test_does_not_claim_synchronous_standby(self):
        self.assertIn('SHOW synchronous_standby_names',RUNNER)
        self.assertIn('async-only measurement',RUNNER)
        self.assertIn('synchronous replication configuration',README)
    def test_no_host_exposed_ports(self):
        self.assertIn('internal: true',COMPOSE)
        self.assertNotIn('ports:',COMPOSE)
        self.assertIn('prooflayer-phase61-http:lab-v1',COMPOSE)
    def test_explicit_cleanup_and_ack(self):
        self.assertIn('validate_acks',RUNNER)
        self.assertIn("'down','-v','--remove-orphans'",RUNNER)
        self.assertIn('prooflayer-p57-',RUNNER)
    def test_scans_are_mandatory(self):
        self.assertIn('validate_vulnerabilities',RUNNER)
        self.assertIn("if not args.scan_images:",RUNNER)
    def test_keeps_phase61_baseline(self):
        for path in ('scripts/run-phase61-http.py','milestones/phase61/compose.yml','milestones/phase61/http_probe.py','tests/test_phase61_http.py'):
            self.assertTrue((ROOT/path).is_file())
    def test_report_tracks_loss_and_observation(self):
        self.assertIn("result['phase62_observed_lost_acknowledged_rows']",RUNNER)
        self.assertIn("result['phase62_loss_observation']",RUNNER)
    def test_sample_size_is_bounded(self):
        self.assertIn('range(8)',RUNNER)
        self.assertIn("'phase62_acknowledged_rows'",RUNNER)

if __name__=='__main__': unittest.main()
