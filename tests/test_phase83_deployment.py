import copy, json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from milestones.phase82 import planning
from milestones.phase83 import readiness
from scripts.phase83_fixture import build_lab_fixture

ROOT=Path(__file__).resolve().parents[1]
TOPO=json.loads((ROOT/'milestones/phase80/topology.example.json').read_text())
IMAGE='example.invalid/etcd@sha256:'+'1'*64
class Phase83Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.dir=Path(self.temp.name);self.plan=self.dir/'plan'
        planning.build_plan(self.plan,TOPO,IMAGE,'phase83-disposable')
        self.tls=self.dir/'tls';build_lab_fixture(self.tls,TOPO,'etcd-a')
        self.data=self.dir/'data';self.data.mkdir()
    def inspect(self,**kw):return readiness.inspect_host(kw.get('plan_dir',self.plan),kw.get('node','etcd-a'),kw.get('tls_dir',self.tls),kw.get('data_dir',self.data))
    def test_01_success(self):self.assertEqual(self.inspect()['status'],'LOCAL_HOST_PREFLIGHT_PASS')
    def test_02_host_not_proven(self):self.assertFalse(self.inspect()['independent_host_proven'])
    def test_03_mtls_not_proven(self):self.assertFalse(self.inspect()['real_cross_host_mtls_executed'])
    def test_04_quorum_not_proven(self):self.assertFalse(self.inspect()['real_quorum_proven'])
    def test_05_production_blocked(self):self.assertEqual(self.inspect()['production'],'BLOCKED')
    def test_06_three_members(self):self.assertEqual(planning.verify_plan(self.plan)['members'],3)
    def test_07_wrong_host(self):
        with self.assertRaises(ValueError):self.inspect(node='etcd-b')
    def test_08_bad_node(self):
        with self.assertRaises(ValueError):self.inspect(node='etcd-z')
    def test_09_missing_ca(self):
        (self.tls/'ca.crt').unlink()
        with self.assertRaises(ValueError):self.inspect()
    def test_10_missing_peer_key(self):
        (self.tls/'peer.key').unlink()
        with self.assertRaises(ValueError):self.inspect()
    def test_11_wrong_peer_key(self):
        (self.tls/'peer.key').write_bytes((self.tls/'server.key').read_bytes())
        with self.assertRaisesRegex(ValueError,'key_mismatch'):self.inspect()
    def test_12_wrong_server_key(self):
        (self.tls/'server.key').write_bytes((self.tls/'peer.key').read_bytes())
        with self.assertRaisesRegex(ValueError,'key_mismatch'):self.inspect()
    def test_13_wrong_ca(self):
        other=self.dir/'other';build_lab_fixture(other,TOPO,'etcd-a')
        (self.tls/'ca.crt').write_bytes((other/'ca.crt').read_bytes())
        with self.assertRaises(ValueError):self.inspect()
    def test_14_wrong_host_cert(self):
        other=self.dir/'other';build_lab_fixture(other,TOPO,'etcd-b')
        (self.tls/'peer.crt').write_bytes((other/'peer.crt').read_bytes())
        with self.assertRaises(ValueError):self.inspect()
    def test_15_nonempty_data_refused(self):
        (self.data/'member').write_text('some-data')
        with self.assertRaisesRegex(ValueError,'nonempty_data'):self.inspect()
    def test_16_missing_data_refused(self):
        self.data.rmdir()
        with self.assertRaises(ValueError):self.inspect()
    def test_17_wrong_compose_refused(self):
        obj=json.loads((self.plan/'etcd-a.compose.json').read_text());obj['services']['etcd']['restart']='always'
        (self.plan/'etcd-a.compose.json').write_text(json.dumps(obj))
        with self.assertRaises(ValueError):self.inspect()
    def test_18_manifest_tamper_refused(self):
        obj=json.loads((self.plan/'manifest.json').read_text());obj['deployment_id']='bad-deployment'
        (self.plan/'manifest.json').write_text(json.dumps(obj))
        with self.assertRaises(ValueError):self.inspect()
    def test_19_no_extra_files_plan(self):
        (self.plan/'rogue.txt').write_text('rogue')
        with self.assertRaises(ValueError):self.inspect()
    def test_20_no_trusted_ownership_claim(self):self.assertFalse(self.inspect()['certificates']['windows_acl_independently_verified'])
    def test_21_readonly_reject_http(self):
        with self.assertRaises(ValueError):readiness.read_only_observation('http://10.78.0.11:2379',self.tls/'ca.crt',self.tls/'server.crt',self.tls/'server.key')
    def test_22_readonly_reject_public_ip(self):
        with self.assertRaises(ValueError):readiness.read_only_observation('https://8.8.8.8:2379',self.tls/'ca.crt',self.tls/'server.crt',self.tls/'server.key')
    def test_23_readonly_reject_credentials(self):
        with self.assertRaises(ValueError):readiness.read_only_observation('https://user:pass@10.78.0.11:2379',self.tls/'ca.crt',self.tls/'server.crt',self.tls/'server.key')
    def test_24_timeout_bounds(self):
        with self.assertRaises(ValueError):readiness.read_only_observation('https://10.78.0.11:2379',self.tls/'ca.crt',self.tls/'server.crt',self.tls/'server.key',timeout=0)
    def test_25_compose_tls(self):
        obj=json.loads((self.plan/'etcd-a.compose.json').read_text())
        self.assertIn('--client-cert-auth=true',obj['services']['etcd']['command'])
    def test_26_no_public_ports(self):
        obj=json.loads((self.plan/'etcd-a.compose.json').read_text())
        self.assertNotIn('ports',obj['services']['etcd'])
    def test_27_restarts_disabled(self):
        obj=json.loads((self.plan/'etcd-a.compose.json').read_text())
        self.assertEqual(obj['services']['etcd']['restart'],'no')
    def test_28_phase82_preserved(self):self.assertTrue((ROOT/'milestones/phase82/planning.py').is_file())
    def test_29_phase81_preserved(self):self.assertTrue((ROOT/'milestones/phase81/evidence.py').is_file())
    def test_30_no_docker_in_cli(self):
        src=(ROOT/'scripts/run-phase83-deployment.py').read_text()
        self.assertNotIn('docker compose up',src)
    def test_31_requires_ack(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase83-deployment.py'),'rehearse'],capture_output=True,text=True,cwd=ROOT)
        self.assertNotEqual(p.returncode,0)
    def test_32_validate_offline(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase83-deployment.py'),'validate'],capture_output=True,text=True,cwd=ROOT)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',p.stdout)
    def test_33_rehearse_offline(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase83-deployment.py'),'rehearse','--ack-disposable'],capture_output=True,text=True,cwd=ROOT)
        self.assertEqual(p.returncode,0,p.stdout)
        self.assertIn('PHASE83_DEPLOYMENT_PREFLIGHT: PASS',p.stdout)
    def test_34_host_inspection_requires_ack(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase83-deployment.py'),'inspect-host','--plan-dir',str(self.plan),'--node','etcd-a','--tls-dir',str(self.tls),'--data-dir',str(self.data)],capture_output=True,text=True,cwd=ROOT)
        self.assertNotEqual(p.returncode,0)
    def test_35_live_observation_requires_ack(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase83-deployment.py'),'observe-live','--endpoint','https://10.78.0.11:2379','--cacert',str(self.tls/'ca.crt'),'--cert',str(self.tls/'server.crt'),'--key',str(self.tls/'server.key')],capture_output=True,text=True,cwd=ROOT)
        self.assertNotEqual(p.returncode,0)
    def test_36_readonly_only_commands(self):
        src=(ROOT/'milestones/phase83/readiness.py').read_text()
        self.assertIn("['endpoint','status','-w','json']",src)
        self.assertIn("['member','list','-w','json']",src)
    def test_37_certificate_pins_deterministic(self):
        self.assertEqual(self.inspect()['certificates']['certificate_pins_sha256'],self.inspect()['certificates']['certificate_pins_sha256'])
    def test_38_ca_issuer_checked(self):
        self.assertIn('ca_sha256',self.inspect()['certificates'])
    def test_39_no_fencing(self):
        r=json.loads((ROOT/'milestones/phase83/local-reports/phase83-decision.json').read_text())
        self.assertFalse(r['external_fencing_executed'])
    def test_40_no_promotion(self):
        r=json.loads((ROOT/'milestones/phase83/local-reports/phase83-decision.json').read_text())
        self.assertFalse(r['promotion_authorized'])
if __name__=='__main__':unittest.main()
