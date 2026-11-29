"""Phase 66 design validator tests; intentionally no real infrastructure changes."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/'scripts/run-phase66-validation.py'
spec = importlib.util.spec_from_file_location('phase66_validator', SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
REFERENCE = json.loads((ROOT/'milestones/phase66/proposed-topology.json').read_text())

class Phase66ArchitectureTests(unittest.TestCase):
    def check_rejected(self, transform, gate):
        x=copy.deepcopy(REFERENCE)
        transform(x)
        self.assertIn(gate,[r['gate'] for r in mod.validate(x)])

    def test_reference_policy_passes(self):
        self.assertEqual(mod.validate(REFERENCE), [])
    def test_design_only_production_blocked(self):
        d=mod.decision(REFERENCE, 'reference')
        self.assertEqual(d['architecture_validation'],'PASS')
        self.assertEqual(d['production'],'BLOCKED')
        self.assertEqual(d['ha'],'NOT_PROVEN')
        self.assertFalse(d['real_multi_host_executed'])
        self.assertFalse(d['independent_fencing_executed'])
        self.assertEqual(d['concurrent_writer_safety_proven'],'NOT_PROVEN')
    def test_reject_same_host(self):
        self.check_rejected(lambda x:x['hosts'].__setitem__(1,{**x['hosts'][1],'id':'host-a'}),'host_identity')
    def test_reject_collocated_domains(self):
        self.check_rejected(lambda x:x['hosts'][1].update(failure_domain='zone-a'),'etcd_domains')
    def test_reject_even_etcd(self):
        self.check_rejected(lambda x:x['etcd_members'].pop(),'etcd_quorum')
    def test_reject_same_etcd_host(self):
        self.check_rejected(lambda x:x['etcd_members'][1].update(host='host-a'),'etcd_placement')
    def test_reject_pg_colocation(self):
        self.check_rejected(lambda x:x['postgres_nodes'][1].update(host='host-a'),'pg_placement')
    def test_reject_shared_writable_storage(self):
        self.check_rejected(lambda x:x['postgres_nodes'][0].update(data_volume='shared_rw'),'storage_isolation')
    def test_reject_missing_etcd_mtls(self):
        self.check_rejected(lambda x:x['security'].update(etcd_client_mtls=False),'security_etcd_client_mtls')
    def test_reject_rest_no_auth(self):
        self.check_rejected(lambda x:x['security'].update(patroni_rest_auth=False),'security_patroni_rest_auth')
    def test_reject_no_rotation(self):
        self.check_rejected(lambda x:x['security'].update(certificate_rotation_plan=False),'security_certificate_rotation_plan')
    def test_reject_internal_fencing(self):
        self.check_rejected(lambda x:x['fencing'].update(authority='patroni_host'),'fencing_authority')
    def test_reject_soft_network_only_fencing(self):
        self.check_rejected(lambda x:x['fencing'].update(mechanism='docker_network_disconnect'),'fencing_mechanism')
    def test_reject_no_fence_confirmation(self):
        self.check_rejected(lambda x:x['fencing'].update(verified_off_before_new_writer=False),'fencing_order')
    def test_reject_unsafe_unknown(self):
        self.check_rejected(lambda x:x['fencing'].update(fail_closed_on_unknown=False),'fencing_fail_closed')
    def test_reject_shared_fencing_credentials(self):
        self.check_rejected(lambda x:x['fencing'].update(privileged_actor_separated=False),'fencing_separation')
    def test_reject_missing_external_evidence(self):
        self.check_rejected(lambda x:x['evidence_required'].remove('concurrent_writer_probe'),'evidence')
    def test_reject_false_deployed_claim(self):
        self.check_rejected(lambda x:x.update(deployment_status='RUNNING'),'deployment_label')
    def test_failure_scenarios_present(self):
        matrix=json.loads((ROOT/'milestones/phase66/failure-matrix.json').read_text())
        self.assertEqual(matrix['scope'],'PROPOSED_NOT_EXECUTED')
        ids={s['id'] for s in matrix['scenarios']}
        self.assertTrue({'former-primary-isolated','etcd-majority-loss','fence-controller-unavailable','fence-ack-ambiguous','host-rejoin'}.issubset(ids))
    def test_cli_report_and_no_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'result.json'
            cp=subprocess.run([sys.executable,str(SCRIPT),'validate','--output',str(target)],capture_output=True,text=True,timeout=20)
            self.assertEqual(cp.returncode,0,cp.stderr)
            self.assertEqual(json.loads(target.read_text())['production'],'BLOCKED')
            self.assertIn('PHASE66_ARCHITECTURE: PASS',cp.stdout)
    def test_cli_rejects_modified_topology(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'invalid.json';output=Path(tmp)/'out.json'
            bad=copy.deepcopy(REFERENCE);bad['fencing']['fail_closed_on_unknown']=False
            target.write_text(json.dumps(bad))
            cp=subprocess.run([sys.executable,str(SCRIPT),'validate','--topology',str(target),'--output',str(output)],capture_output=True,text=True,timeout=20)
            self.assertEqual(cp.returncode,1)
            self.assertEqual(json.loads(output.read_text())['architecture_validation'],'BLOCKED')
    def test_keeps_phase65_baseline(self):
        self.assertTrue((ROOT/'scripts/run-phase65-partition.py').is_file())
        self.assertTrue((ROOT/'tests/test_phase65_partition.py').is_file())
    def test_never_starts_real_fencing(self):
        code=SCRIPT.read_text()
        self.assertNotIn('docker run',code)
        self.assertNotIn('poweroff',code)
        self.assertNotIn('cloud_instance_stop(',code)

if __name__=='__main__':unittest.main()
