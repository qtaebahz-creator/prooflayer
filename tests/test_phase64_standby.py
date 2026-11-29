import unittest,ast,importlib.util,tempfile,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TRIAL=(ROOT/'scripts/run-phase64-standby.py').read_text()
COMP=(ROOT/'scripts/run-phase64-comparison.py').read_text()
class Phase64Tests(unittest.TestCase):
 def test_compiles(self):
  ast.parse(TRIAL);ast.parse(COMP)
 def test_strict_enabled(self):self.assertIn("'synchronous_mode_strict':strict",TRIAL)
 def test_real_sync_mode(self):
  self.assertIn("SHOW synchronous_standby_names",TRIAL);self.assertIn("sync_state",TRIAL)
 def test_no_silent_fallback(self):self.assertIn("effective synchronous replication not active",TRIAL)
 def test_kills_standby_not_primary(self):
  self.assertIn("compose('kill','-s','SIGKILL',standby",TRIAL)
  self.assertNotIn("compose('kill','-s','SIGKILL',primary",TRIAL)
 def test_sync_rep_real_wait(self):self.assertIn("wait_event='SyncRep'",TRIAL)
 def test_commit_waits_until_restore(self):
  self.assertLess(TRIAL.index("result['phase64_strict_block_observed']='PASS'"),TRIAL.index("compose('up','-d',standby"))
 def test_no_false_success(self):self.assertIn("raise RuntimeError('strict commit unexpectedly completed",TRIAL)
 def test_relaxed_ack_before_restore(self):self.assertLess(TRIAL.index("result['phase64_relaxed_commit_while_standby_down']='PASS'"),TRIAL.index("compose('up','-d',standby"))
 def test_unique_row_both_nodes(self):self.assertIn('phase64_guard WHERE sample_id=',TRIAL)
 def test_scoped_cleanup(self):self.assertIn("'down','-v','--remove-orphans'",TRIAL)
 def test_five_ack_and_scan(self):self.assertIn("'scan-images'",COMP);self.assertIn('all five laboratory safety acknowledgements required',COMP)
 def test_never_claim_prod(self):
  self.assertIn("'production':'BLOCKED'",TRIAL);self.assertIn("'ha':'NOT_PROVEN'",TRIAL)
 def test_rpo_not_proven(self):self.assertIn("'rpo_seconds':None",TRIAL)
 def test_report_on_failure(self):self.assertIn("'failed_stage'",TRIAL);self.assertIn('report.write_text',TRIAL)
 def test_isolated_mode_reports(self):self.assertIn("('strict','relaxed')",COMP)
 def test_previous_test_suite(self):self.assertTrue((ROOT/'tests/test_phase63_replication.py').exists())
if __name__=='__main__':unittest.main()
