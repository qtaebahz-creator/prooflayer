"""Phase63 mode comparison invariants, without pretending to run Docker."""
import ast, pathlib, unittest, tempfile, json
from importlib.util import spec_from_file_location, module_from_spec
ROOT=pathlib.Path(__file__).resolve().parents[1]
TRIAL=(ROOT/'scripts/run-phase63-trial.py').read_text()
MASTER=(ROOT/'scripts/run-phase63-comparison.py').read_text()
README=(ROOT/'milestones/phase63/PHASE63_README.md').read_text()

def load_master():
    spec=spec_from_file_location('p63_master',ROOT/'scripts/run-phase63-comparison.py')
    module=module_from_spec(spec);spec.loader.exec_module(module);return module

class Phase63Tests(unittest.TestCase):
    def test_sources_compile(self):
        ast.parse(TRIAL);ast.parse(MASTER)
    def test_explicit_effective_sync_verification(self):
        for s in ('synchronous_mode_strict','synchronous_node_count','SHOW synchronous_standby_names','pg_stat_replication','sync_state','phase63_sync_config_verified'):
            self.assertIn(s,TRIAL)
    def test_sync_mode_does_not_fallback(self):
        self.assertIn("synchronous replication was not active/verified",TRIAL)
        self.assertIn("result['phase63_configuration']='PASS'",TRIAL)
    def test_async_mode_checks_empty_standby(self):
        self.assertIn('asynchronous trial unexpectedly has synchronous standby',TRIAL)
    def test_mode_and_report_paths_are_bounded(self):
        self.assertIn("re.fullmatch(r'[A-Za-z0-9_-]{1,48}'",TRIAL)
        self.assertIn("REPORT_ROOT=ROOT/'milestones/phase63/local-reports'",TRIAL)
    def test_no_prod_claim(self):
        for s in ("'production':'BLOCKED'","'ha':'NOT_PROVEN'","'rpo_seconds':None"):
            self.assertIn(s,TRIAL+MASTER)
    def test_five_acks_and_scoped_cleanup(self):
        self.assertIn('validate_acks',TRIAL)
        self.assertIn("'down','-v','--remove-orphans'",TRIAL)
        self.assertIn('all(getattr(args,flag) for flag in flags)',MASTER)
    def test_scans_before_containers(self):
        self.assertLess(TRIAL.index('validate_vulnerabilities(json.loads(text))'),TRIAL.index("current_stage='compose_config'"))
    def test_lsn_and_acknowledged_id_reconciliation(self):
        for s in ('reconcile_acknowledged','pg_current_wal_lsn()','phase62_acknowledged_rows','phase62_observed_lost_acknowledged_rows'):
            self.assertIn(s,TRIAL)
    def test_preserve_prior_release(self):
        for item in ('milestones/phase62/PHASE62_README.md','scripts/run-phase62-rpo.py','tests/test_phase62_rpo.py','milestones/phase61/compose.yml'):
            self.assertTrue((ROOT/item).is_file())
    def test_synthetic_aggregate(self):
        m=load_master()
        sample={'phase62_acknowledged_rows':16,'phase62_observed_lost_acknowledged_rows':0,'rto_seconds':36.3,'client_rto_seconds':48.1,'phase62_lsn_samples':[{'wal_replay_gap_bytes':0}]}
        s=m.summarize('asynchronous',[sample,sample]);self.assertEqual(s['trials'],2)
        self.assertEqual(s['observed_total_acknowledged'],32)
        self.assertIsNone(s['rpo_seconds'])
    def test_missing_values_not_fabricated(self):
        s=load_master().summarize('synchronous',[{'phase62_acknowledged_rows':16}])
        self.assertEqual(s['rto_seconds']['samples'],0)
        self.assertIsNone(s['rto_seconds']['median'])
    def test_multi_trials_bounds(self):
        self.assertIn('1<=args.trials_per_mode<=5',MASTER)
        self.assertIn('if errors:break',MASTER)
    def test_documentation_does_not_guarantee_zero_rpo(self):
        self.assertIn('do not establish RPO=0',README)
        self.assertIn('synchronous_mode_strict=false',README)
    def test_disposable_compose_private(self):
        comp=(ROOT/'milestones/phase62/compose.yml').read_text()
        self.assertIn('internal: true',comp)
        self.assertNotIn('ports:',comp)
    def test_failure_keeps_report(self):
        self.assertIn("report.write_text(json.dumps(result",TRIAL)
        self.assertIn("path.write_text(json.dumps(overall",MASTER)

if __name__=='__main__':unittest.main()
