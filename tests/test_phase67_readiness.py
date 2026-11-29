"""Phase 67 offline validation tests; no host, cloud or docker operations."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'scripts/run-phase67-readiness.py'
spec=importlib.util.spec_from_file_location('prooflayer_phase67_readiness',SCRIPT)
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
FILES=['inventory-template.json','security-template.json','fencing-contract.json','evidence-register.json']
TEMPLATES=[json.loads((ROOT/'milestones/phase67'/f).read_text(encoding='utf-8')) for f in FILES]

class Phase67Tests(unittest.TestCase):
    def setUp(self):self.docs=copy.deepcopy(TEMPLATES)
    def errors(self):return [x['gate'] for x in mod.validate(*self.docs)[0]]
    def pending(self):return [x['gate'] for x in mod.validate(*self.docs)[1]]
    def test_template_policy_passes(self):self.assertEqual(self.errors(),[])
    def test_offline_remains_blocked(self):
        d=mod.decision(*self.docs)
        self.assertEqual(d['configuration_policy'],'PASS')
        self.assertEqual(d['deployment_readiness'],'BLOCKED')
        self.assertFalse(d['independent_fencing_executed'])
        self.assertFalse(d['network_tls_handshake_executed'])
        self.assertEqual(d['production'],'BLOCKED')
        self.assertEqual(d['ha'],'NOT_PROVEN')
    def test_missing_inventory_pending(self):
        self.assertIn('host_address_host-a',self.pending())
        self.assertIn('host_attestation_host-b',self.pending())
    def test_missing_fencing_pending(self):self.assertIn('fence_controller',self.pending())
    def test_missing_tls_pending(self):self.assertIn('tls_material_etcd_ca_file',self.pending())
    def test_missing_evidence_pending(self):self.assertIn('evidence_concurrent_writers',self.pending())
    def test_reject_duplicate_host(self):
        self.docs[0]['hosts'][1]['id']='host-a';self.assertIn('host_identity',self.errors())
    def test_reject_same_failure_domain(self):
        self.docs[0]['hosts'][1]['failure_domain']='zone-a';self.assertIn('failure_domains',self.errors())
    def test_reject_even_etcd(self):
        self.docs[0]['etcd_members'].pop();self.assertIn('etcd_members',self.errors())
    def test_reject_collocated_etcd(self):
        self.docs[0]['etcd_members'][1]['host']='host-a';self.assertIn('etcd_placement',self.errors())
    def test_reject_collocated_pg(self):
        self.docs[0]['postgres_nodes'][1]['host']='host-a';self.assertIn('postgres_placement',self.errors())
    def test_reject_shared_storage(self):
        self.docs[0]['postgres_nodes'][0]['storage']='shared_rw';self.assertIn('storage',self.errors())
    def test_reject_missing_tls(self):
        self.docs[1]['etcd']['peer_tls_required']=False;self.assertIn('security_etcd_peer_tls_required',self.errors())
    def test_reject_patroni_without_auth(self):
        self.docs[1]['patroni']['rest_auth_required']=False;self.assertIn('security_patroni_rest_auth_required',self.errors())
    def test_reject_permissive_network(self):
        self.docs[1]['network']['default_deny']=False;self.assertIn('default_deny',self.errors())
    def test_reject_no_rotation(self):
        self.docs[1]['rotation']['enabled']=False;self.assertIn('rotation',self.errors())
    def test_reject_embedded_private_key(self):
        self.docs[1]['etcd']['key_file']='-----BEGIN PRIVATE KEY-----abc'
        self.assertIn('tls_reference_etcd_key_file',self.errors())
    def test_reject_internal_fencer(self):
        self.docs[2]['authority']='primary_host';self.assertIn('fence_independence',self.errors())
    def test_reject_soft_fencer(self):
        self.docs[2]['mechanism']='network_disconnect';self.assertIn('fence_independence',self.errors())
    def test_reject_unknown_fencing_success(self):
        self.docs[2]['unknown_outcome']='ALLOW';self.assertIn('fence_unknown_outcome',self.errors())
    def test_reject_fence_timeout_success(self):
        self.docs[2]['failure_outcome']='ALLOW';self.assertIn('fence_failure_outcome',self.errors())
    def test_reject_unverified_fence_order(self):
        self.docs[2]['verified_off_before_new_writer']=False
        self.assertIn('fence_verified_off_before_new_writer',self.errors())
    def test_reject_enabled_fence_executor(self):
        self.docs[2]['executor_configured']=True;self.assertIn('no_fence_execution',self.errors())
    def test_reject_missing_audit(self):
        self.docs[2]['audit_fields'].remove('evidence_digest');self.assertIn('fence_audit',self.errors())
    def test_reject_forged_evidence(self):
        self.docs[3]['required'][0]['status']='VERIFIED';self.assertIn('evidence_unverified_failure_domain_independence',self.errors())
    def test_reject_missing_evidence_category(self):
        self.docs[3]['required'].pop();self.assertIn('evidence_categories',self.errors())
    def test_reject_real_claim(self):
        self.docs[0]['scope']='DEPLOYED';self.assertIn('inventory_scope',self.errors())
    def test_reject_live_approval(self):
        self.docs[0]['operator_approved_for_real_preflight']=True;self.assertIn('no_live_execution',self.errors())
    def test_testnet_address_not_evidence(self):
        self.docs[0]['hosts'][0]['management_address']='192.0.2.10'
        self.assertIn('host_address_host-a',self.pending())
    def test_cli_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'report.json'
            cp=subprocess.run([sys.executable,str(SCRIPT),'validate','--output',str(out)],capture_output=True,text=True,timeout=20)
            self.assertEqual(cp.returncode,0,cp.stderr)
            d=json.loads(out.read_text(encoding='utf8'))
            self.assertEqual(d['deployment_readiness'],'BLOCKED')
            self.assertEqual(d['configuration_policy'],'PASS')
    def test_cli_rejects_unsafe_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv=Path(tmp)/'inventory.json';out=Path(tmp)/'result.json'
            bad=copy.deepcopy(TEMPLATES[0]);bad['hosts'][0]['failure_domain']='zone-b'
            inv.write_text(json.dumps(bad))
            cp=subprocess.run([sys.executable,str(SCRIPT),'validate','--inventory',str(inv),'--output',str(out)],capture_output=True,text=True,timeout=20)
            self.assertEqual(cp.returncode,1)
            self.assertEqual(json.loads(out.read_text())['configuration_policy'],'BLOCKED')
    def test_phase66_preserved(self):
        self.assertTrue((ROOT/'tests/test_phase66_architecture.py').is_file())
        self.assertTrue((ROOT/'scripts/run-phase66-validation.py').is_file())
    def test_offline_script_never_calls_external_programs(self):
        code=SCRIPT.read_text()
        self.assertNotIn('subprocess',code)
        self.assertNotIn('socket.create_connection',code)
        self.assertNotIn('requests.get',code)
        self.assertNotIn('boto3',code)
        self.assertNotIn('os.system',code)

if __name__=='__main__':unittest.main()
