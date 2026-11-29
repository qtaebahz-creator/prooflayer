"""Phase76 policy, evidence, and deterministic fake-transport tests.

No test here claims that Docker/etcd was run.
"""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase76 import metrics
from milestones.phase75 import matrix
from milestones.phase72.security import check_compose_policy

def good():
    m={
      'pre':{'status':'PASS','forwarded':False,'commit_observed':False,'reconciliation':'NOT_CONSUMED_OBSERVED','retry_attempted':False,'promotion_authorized':False},
      'post':{'status':'PASS','forwarded':True,'commit_observed':True,'reconciliation':'CONSUMED_OBSERVED_NO_AUTHORIZATION','replay_rejected':True,'promotion_authorized':False},
      'delay':{'status':'PASS','forwarded':True,'commit_observed':True,'reconciliation':'CONSUMED_OBSERVED_NO_AUTHORIZATION','replay_rejected':True,'promotion_authorized':False},
      'stress':{'status':'PASS','independent_processes':8,'accepted':1,'replay_rejected':7,'promotion_authorized':False}
    }
    return {'status':'PASS','matrix':m,'elapsed_ms':{'pre':2.3,'post':7.2,'delay':3010,'stress':91.5},'reconcile_rpc_ms':{'pre':1.2,'post':1.3,'delay':1.4}}

def chain(n=3):
    rows=[]
    for i in range(1,n+1):
        d=good();d['elapsed_ms']['pre']+=i
        rows.append(metrics.seal_trial(i,d,rows[-1]['sha256'] if rows else '0'*64))
    return rows

class Phase76Tests(unittest.TestCase):
    def test_complete_trial(self):self.assertTrue(metrics.validate_trial(good()))
    def test_missing_mode(self):
        x=good();del x['matrix']['post']
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_missing_reconciliation_rpc(self):
        x=good();del x['reconcile_rpc_ms']['pre']
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_negative_reconciliation_rpc(self):
        x=good();x['reconcile_rpc_ms']['post']=-1
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_missing_timing(self):
        x=good();del x['elapsed_ms']['delay']
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_nan_time(self):
        x=good();x['elapsed_ms']['post']=float('nan')
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_negative_time(self):
        x=good();x['elapsed_ms']['post']=-0.1
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_bool_is_not_duration(self):
        x=good();x['elapsed_ms']['pre']=True
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_unbounded_time(self):
        x=good();x['elapsed_ms']['post']=180001
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_post_requires_consumed(self):
        x=good();x['matrix']['post']['reconciliation']='NOT_CONSUMED_OBSERVED'
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_pre_never_retries(self):
        x=good();x['matrix']['pre']['retry_attempted']=True
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_pre_not_forwarded(self):
        x=good();x['matrix']['pre']['forwarded']=True
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_stress_single_winner(self):
        x=good();x['matrix']['stress']['accepted']=2
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_no_promotion(self):
        x=good();x['matrix']['pre']['promotion_authorized']=True
        with self.assertRaises(ValueError):metrics.validate_trial(x)
    def test_chain_valid(self):self.assertTrue(metrics.verify_chain(chain())['verified'])
    def test_chain_tamper_timing(self):
        rows=chain();rows[1]['result']['elapsed_ms']['pre']=999
        self.assertFalse(metrics.verify_chain(rows)['verified'])
    def test_chain_tamper_status(self):
        rows=chain();rows[0]['result']['matrix']['stress']['accepted']=3
        self.assertFalse(metrics.verify_chain(rows)['verified'])
    def test_chain_missing_trial(self):
        rows=chain();rows.pop(1)
        self.assertFalse(metrics.verify_chain(rows)['verified'])
    def test_chain_reorder(self):
        rows=chain();rows[0],rows[1]=rows[1],rows[0]
        self.assertFalse(metrics.verify_chain(rows)['verified'])
    def test_chain_duplicate(self):
        rows=chain();rows.append(rows[-1])
        self.assertFalse(metrics.verify_chain(rows)['verified'])
    def test_no_chain_empty(self):self.assertFalse(metrics.verify_chain([])['verified'])
    def test_aggregate(self):
        a=metrics.aggregate(chain())
        self.assertEqual(a['stress_total_accepted'],3)
        self.assertEqual(a['stress_total_rejected'],21)
        self.assertEqual(a['per_mode']['delay']['p95_nearest_rank_ms'],3010)
    def test_aggregate_refuses_tamper(self):
        rows=chain();rows[0]['sha256']='0'*64
        with self.assertRaises(ValueError):metrics.aggregate(rows)
    def test_digest_deterministic(self):self.assertEqual(metrics.sha(good()),metrics.sha(good()))
    def test_policy_unproven(self):
        d=metrics.decision();self.assertEqual(d['production'],'BLOCKED')
        self.assertEqual(d['ha'],'NOT_PROVEN');self.assertEqual(d['rto_proven'],'NOT_PROVEN')
        self.assertFalse(d['external_attestation'])
    def test_compose_internal(self):
        s=(ROOT/'milestones/phase76'/'compose.yml').read_text()
        self.assertEqual(check_compose_policy(s),'COMPOSE_TLS_POLICY_PASS_NOT_RUNTIME_PROOF')
        self.assertNotIn('    ports:',s)
        self.assertIn('/work/scripts/phase76-container-probe.py',s)
    def test_run_scoped_and_recreates(self):
        s=(ROOT/'scripts'/'run-phase76-trials.py').read_text()
        for word in ('--force-recreate','--no-deps','--volumes','--remove-orphans','all_disposable_lab_acknowledgements_required','metrics.verify_chain'):
            self.assertIn(word,s)
    def test_session_and_quorum_retained(self):
        s=(ROOT/'scripts'/'run-phase76-trials.py').read_text()
        self.assertIn("session('during')",s)
        self.assertIn("'etcd2','etcd3'",s)
    def test_old_phase75_retained(self):
        self.assertTrue((ROOT/'scripts'/'run-phase75-matrix.py').exists())
        self.assertTrue((ROOT/'milestones/phase75'/'matrix.py').exists())
    def test_probe_real_process_pool(self):
        s=(ROOT/'scripts'/'phase76-container-probe.py').read_text()
        self.assertIn('ProcessPoolExecutor(max_workers=8)',s)
        self.assertIn('time.perf_counter_ns()',s)
        self.assertIn('verify_fault(mode',s)
    def test_offline_validation_does_not_call_docker(self):
        spec=importlib.util.spec_from_file_location('phase76_cli',ROOT/'scripts'/'run-phase76-trials.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(mod,'REPORT',Path(td)/'test.json'):
                with mock.patch.object(mod,'run',side_effect=AssertionError('unexpected Docker')):
                    self.assertEqual(mod.main(['validate','--trials','3']),0)
                report=json.loads((Path(td)/'test.json').read_text())
                self.assertEqual(report['status'],'OFFLINE_PASS_RUNTIME_NOT_EXECUTED')
                self.assertEqual(report['production'],'BLOCKED')
    def test_invalid_trials_cli(self):
        spec=importlib.util.spec_from_file_location('phase76_cli2',ROOT/'scripts'/'run-phase76-trials.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        for v in ('0','1','11','-1'):
            with self.assertRaises(SystemExit):mod.main(['validate','--trials',v])

if __name__=='__main__':unittest.main()
