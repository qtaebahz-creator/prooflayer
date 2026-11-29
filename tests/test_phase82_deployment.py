"""Phase 82 offline plans and fail-closed security tests."""
import copy,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from milestones.phase82 import planning as p
ROOT=Path(__file__).resolve().parents[1]
TOPO=json.loads((ROOT/'milestones/phase80/topology.example.json').read_text())
IMAGE='quay.io/coreos/etcd@sha256:'+'a'*64
DEPLOY='phase82-test-lab'
RUNNER=ROOT/'scripts/run-phase82-deployment.py'

class Phase82Tests(unittest.TestCase):
    def topo(self):return copy.deepcopy(TOPO)
    def test_01_valid_topology(self):self.assertIsNotNone(p.preflight(self.topo(),IMAGE,DEPLOY))
    def test_02_three_members(self):self.assertEqual(len(p.plan_files(self.topo(),IMAGE,DEPLOY)),4)
    def test_03_strict_topology(self):
        t=self.topo();t['extra']=1
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_04_two_members(self):
        t=self.topo();t['members'].pop()
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_05_duplicate_fault_domain(self):
        t=self.topo();t['members'][1]['fault_domain']=t['members'][0]['fault_domain']
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_06_duplicate_ip(self):
        t=self.topo();t['members'][1]['advertise_ip']=t['members'][0]['advertise_ip']
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_07_public_address(self):
        t=self.topo();t['members'][0]['advertise_ip']='8.8.8.8'
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_08_loopback_address(self):
        t=self.topo();t['members'][0]['advertise_ip']='127.0.0.1'
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_09_bad_image_tag(self):
        with self.assertRaises(ValueError):p.preflight(self.topo(),'quay.io/coreos/etcd:latest',DEPLOY)
    def test_10_no_placeholder_digest(self):
        with self.assertRaises(ValueError):p.preflight(self.topo(),'quay.io/etcd@sha256:'+'0'*64,DEPLOY)
    def test_11_bad_deployment(self):
        with self.assertRaises(ValueError):p.preflight(self.topo(),IMAGE,'../../evil')
    def test_12_fencing_disabled(self):
        t=self.topo();t['fencing']='ACTIVE'
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_13_promotion_disabled(self):
        t=self.topo();t['promotion']='ACTIVE'
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_14_production_blocked(self):
        t=self.topo();t['production']='READY'
        with self.assertRaises(ValueError):p.preflight(t,IMAGE,DEPLOY)
    def test_15_compose_tls_enabled(self):
        c=p.compose_for('etcd-a',self.topo(),IMAGE,DEPLOY);cmd=c['services']['etcd']['command']
        self.assertIn('--client-cert-auth=true',cmd);self.assertIn('--peer-client-cert-auth=true',cmd)
        self.assertIn('--auto-tls=false',cmd);self.assertIn('--peer-auto-tls=false',cmd)
    def test_16_compose_no_public_wildcards(self):
        blob=json.dumps(p.compose_for('etcd-a',self.topo(),IMAGE,DEPLOY))
        self.assertNotIn('0.0.0.0',blob);self.assertNotIn('ports',blob)
    def test_17_host_network_linux_only(self):
        self.assertEqual(p.compose_for('etcd-a',self.topo(),IMAGE,DEPLOY)['services']['etcd']['network_mode'],'host')
    def test_18_compose_non_auto_restart(self):
        s=p.compose_for('etcd-a',self.topo(),IMAGE,DEPLOY)['services']['etcd']
        self.assertEqual(s['restart'],'no');self.assertIn('ALL',s['cap_drop'])
    def test_19_all_three_cluster_members(self):
        cmd=p.compose_for('etcd-b',self.topo(),IMAGE,DEPLOY)['services']['etcd']['command']
        cluster=next(x for x in cmd if x.startswith('--initial-cluster='))
        self.assertTrue(all(h in cluster for h in p.NODES))
    def test_20_success_plan_verified(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            self.assertEqual(p.verify_plan(path)['status'],'OFFLINE_PLAN_INTEGRITY_PASS')
    def test_21_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            with self.assertRaises(ValueError):p.build_plan(path,self.topo(),IMAGE,DEPLOY)
    def test_22_reject_tampered_compose(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            f=path/'etcd-a.compose.json';f.write_bytes(f.read_bytes().replace(b'2379',b'9000',1))
            with self.assertRaises(ValueError):p.verify_plan(path)
    def test_23_reject_tampered_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            f=path/'manifest.json';j=json.loads(f.read_text());j['safety']['ha']='PROVEN';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):p.verify_plan(path)
    def test_24_reject_extra_file(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            (path/'untrusted').write_text('hello')
            with self.assertRaises(ValueError):p.verify_plan(path)
    def test_25_reject_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            (path/'etcd-a.compose.json').unlink()
            with self.assertRaises(ValueError):p.verify_plan(path)
    def test_26_reject_tampered_topology(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'plan';p.build_plan(path,self.topo(),IMAGE,DEPLOY)
            f=path/'topology.snapshot.json';j=json.loads(f.read_text());j['members'][0]['fault_domain']='rack-unknown';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):p.verify_plan(path)
    def test_27_preflight_no_auto_infrastructure_actions(self):
        s=(ROOT/'scripts/run-phase82-deployment.py').read_text()
        self.assertNotIn('docker compose up',s);self.assertNotIn('subprocess.run',s)
    def test_28_plan_requires_ack(self):
        with tempfile.TemporaryDirectory() as td:
            cmd=[sys.executable,str(RUNNER),'plan','--topology',str(ROOT/'milestones/phase80/topology.example.json'),
                 '--image',IMAGE,'--deployment-id',DEPLOY,'--output-dir',str(Path(td)/'p')]
            r=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0);self.assertFalse((Path(td)/'p').exists())
    def test_29_validate_offline(self):
        r=subprocess.run([sys.executable,str(RUNNER),'validate'],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr+r.stdout);self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',r.stdout)
    def test_30_rehearse_needs_ack(self):
        r=subprocess.run([sys.executable,str(RUNNER),'rehearse'],cwd=ROOT,capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_31_rehearse_offline(self):
        r=subprocess.run([sys.executable,str(RUNNER),'rehearse','--ack-disposable'],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr+r.stdout);self.assertIn('PASS PHASE82_SYNTHETIC_SIGNED_QUORUM_STAGES',r.stdout)
        j=json.loads((ROOT/'milestones/phase82/local-reports/phase82-decision.json').read_text())
        self.assertFalse(j['etcd_three_host_quorum_executed']);self.assertFalse(j['real_failure_injection_executed'])
    def test_32_plan_and_verify_cli(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'p'
            a=subprocess.run([sys.executable,str(RUNNER),'plan','--topology',str(ROOT/'milestones/phase80/topology.example.json'),
                '--image',IMAGE,'--deployment-id',DEPLOY,'--output-dir',str(path),'--ack-lab-only'],cwd=ROOT,capture_output=True,text=True)
            self.assertEqual(a.returncode,0,a.stderr+a.stdout)
            b=subprocess.run([sys.executable,str(RUNNER),'verify-plan','--plan-dir',str(path)],cwd=ROOT,capture_output=True,text=True)
            self.assertEqual(b.returncode,0,b.stderr+b.stdout)
    def test_33_previous_phase_preserved(self):self.assertTrue((ROOT/'milestones/phase81/evidence.py').is_file())
    def test_34_docs_deny_prod(self):
        doc=(ROOT/'docs/history/PHASE82_START_HERE.md').read_text()
        for t in ('NOT_PROVEN','BLOCKED','never', 'Linux'):self.assertIn(t,doc)

if __name__=='__main__':unittest.main()
