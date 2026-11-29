"""Phase68 offline-only preflight/fencing mock regression tests."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts/run-phase68-preflight.py'
spec=importlib.util.spec_from_file_location('phase68_preflight',ROOT/'milestones/phase68/preflight.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
DOCS=[json.loads((ROOT/'milestones/phase67'/p).read_text()) for p in ('inventory-template.json','security-template.json','fencing-contract.json')]

class Phase68Tests(unittest.TestCase):
    def setUp(self):self.docs=copy.deepcopy(DOCS)
    def errors(self):return m.evaluate(*self.docs)[0]
    def test_baseline_policy(self):self.assertEqual(self.errors(),[])
    def test_readiness_blocked(self):
        r=m.decision(*self.docs);self.assertEqual(r['preflight_readiness'],'BLOCKED');self.assertEqual(r['production'],'BLOCKED')
    def test_no_network(self):self.assertFalse(m.decision(*self.docs)['live_network_probes_executed'])
    def test_no_tls_handshake(self):self.assertFalse(m.decision(*self.docs)['tls_handshake_executed'])
    def test_no_real_fence(self):self.assertFalse(m.decision(*self.docs)['live_fencing_executed'])
    def test_ha_unproven(self):self.assertEqual(m.decision(*self.docs)['ha'],'NOT_PROVEN')
    def test_rpo_unproven(self):self.assertEqual(m.decision(*self.docs)['rpo_proven'],'NOT_PROVEN')
    def test_missing_live_evidence(self):self.assertTrue(m.decision(*self.docs)['missing_live_evidence'])
    def test_duplicate_host(self):self.docs[0]['hosts'][1]['id']='host-a';self.assertIn('failure_domain_independence',self.errors())
    def test_duplicate_domain(self):self.docs[0]['hosts'][1]['failure_domain']='zone-a';self.assertIn('failure_domain_independence',self.errors())
    def test_invalid_address(self):self.docs[0]['hosts'][0]['management_address']='localhost';self.assertIn('invalid_address_host-a',self.errors())
    def test_testnet_address(self):self.docs[0]['hosts'][0]['management_address']='192.0.2.10';self.assertIn('invalid_address_host-a',self.errors())
    def test_valid_format_not_runtime_proof(self):
        self.docs[0]['hosts'][0]['management_address']='db.somecompany.org'
        self.assertIn('host_address_runtime_verification_host-a',m.evaluate(*self.docs)[1])
    def test_private_address_rejected_as_live_evidence(self):self.assertEqual(m.address_policy('10.10.1.1'),'REJECT')
    def test_empty_address_pending(self):self.assertEqual(m.address_policy(None),'PENDING')
    def test_reference_only(self):self.assertEqual(m.reference_policy('/etc/prooflayer/etcd.pem'),'REFERENCE_ONLY')
    def test_traversal_reference(self):self.assertEqual(m.reference_policy('../secrets/key.pem'),'REJECT')
    def test_embedded_pem(self):self.assertEqual(m.reference_policy('-----BEGIN PRIVATE KEY-----abc'),'REJECT')
    def test_url_reference(self):self.assertEqual(m.reference_policy('https://example.org/secret'),'REJECT')
    def test_unknown_fence_policy(self):self.docs[2]['unknown_outcome']='ALLOW';self.assertIn('fail_closed_required',self.errors())
    def test_executor_forbidden(self):self.docs[2]['executor_configured']=True;self.assertIn('fence_executor_forbidden',self.errors())
    def test_tls_required(self):self.docs[1]['etcd']['peer_tls_required']=False;self.assertIn('tls_policy_etcd',self.errors())
    def test_patroni_auth_required(self):self.docs[1]['patroni']['rest_auth_required']=False;self.assertIn('tls_policy_patroni',self.errors())
    def test_default_deny_required(self):self.docs[1]['network']['default_deny']=False;self.assertIn('default_deny_required',self.errors())
    def test_scenarios_cover_12(self):self.assertEqual(len(m.run_scenarios()),12)
    def test_only_confirmed_mock_accepted(self):
        results=m.run_scenarios()
        self.assertEqual(results['confirmed']['result'],'SIMULATED_CONFIRMATION_ONLY')
        for name,v in results.items():
            if name!='confirmed':self.assertTrue(v['result'].startswith('BLOCK_'),name)
    def test_outcome_failed_blocks(self):self.assertEqual(m.run_scenarios()['failed']['result'],'BLOCK_UNCONFIRMED')
    def test_outcome_unknown_blocks(self):self.assertEqual(m.run_scenarios()['unknown']['result'],'BLOCK_UNCONFIRMED')
    def test_timeout_blocks(self):self.assertEqual(m.run_scenarios()['timeout']['result'],'BLOCK_UNCONFIRMED')
    def test_stale_blocks(self):self.assertEqual(m.run_scenarios()['stale']['result'],'BLOCK_STALE_EVIDENCE')
    def test_future_blocks(self):self.assertEqual(m.run_scenarios()['future']['result'],'BLOCK_STALE_EVIDENCE')
    def test_wrong_target_blocks(self):self.assertEqual(m.run_scenarios()['wrong_target']['result'],'BLOCK_IDENTITY_MISMATCH')
    def test_wrong_request_blocks(self):self.assertEqual(m.run_scenarios()['wrong_request']['result'],'BLOCK_IDENTITY_MISMATCH')
    def test_missing_controller_blocks(self):self.assertEqual(m.run_scenarios()['missing_controller']['result'],'BLOCK_EVIDENCE_INCOMPLETE')
    def test_false_simulated_blocks(self):self.assertEqual(m.run_scenarios()['not_simulated']['result'],'BLOCK_NOT_SIMULATED')
    def test_execution_allowed_blocks(self):
        req={'execution_allowed':True,'request_id':'sim-001','target_instance_id':'sim-host-a'}
        self.assertEqual(m.simulated_fence(req,{},100),'BLOCK_EXECUTION_FORBIDDEN')
    def test_audit_digest_deterministic(self):self.assertEqual(m.digest_audit({'b':1,'a':2}),m.digest_audit({'a':2,'b':1}))
    def test_previous_phase_retained(self):self.assertTrue((ROOT/'tests/test_phase67_readiness.py').exists())
    def test_cli_runs(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'report.json'
            r=subprocess.run([sys.executable,str(SCRIPT),'validate','--output',str(p)],capture_output=True,text=True,timeout=30)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(json.loads(p.read_text())['fencing_simulator'],'PASS')
    def test_cli_corrupted_input_blocks(self):
        with tempfile.TemporaryDirectory() as t:
            bad=Path(t)/'bad.json';bad.write_text('{broken')
            p=Path(t)/'report.json'
            r=subprocess.run([sys.executable,str(SCRIPT),'validate','--inventory',str(bad),'--output',str(p)],capture_output=True,text=True,timeout=30)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(json.loads(p.read_text())['production'],'BLOCKED')
    def test_compiles(self):
        import ast
        for p in [SCRIPT,ROOT/'milestones/phase68/preflight.py']:
            ast.parse(p.read_text())

if __name__=='__main__': unittest.main()
