"""Phase87: no Docker needed; mocked real docker observation and security gates."""
import json, pathlib, tempfile, unittest, sys, subprocess
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase87 import lab as L
IMG='gcr.io/etcd-development/etcd@sha256:'+'1'*64

class Phase87Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=pathlib.Path(self.tmp.name)/'lab'
    def setup_lab(self): L.prepare(self.path,IMG)
    def test_01_compose(self):
        c=L.compose_template(IMG);self.assertEqual(set(c['services']),set(L.NODES))
    def test_02_internal_net(self):self.assertTrue(L.compose_template(IMG)['networks']['p87-internal']['internal'])
    def test_03_no_ports(self):
        for x in L.compose_template(IMG)['services'].values():self.assertNotIn('ports',x)
    def test_04_tls_enabled(self):
        for x in L.compose_template(IMG)['services'].values():self.assertIn('--peer-client-cert-auth=true',x['command'])
    def test_05_no_restart(self):
        for x in L.compose_template(IMG)['services'].values():self.assertEqual(x['restart'],'no')
    def test_06_readonly_fs(self):
        for x in L.compose_template(IMG)['services'].values():self.assertTrue(x['read_only'])
    def test_07_exact_image_pinned(self):
        with self.assertRaises(ValueError):L.image_check('gcr.io/etcd-development/etcd:v3.6.0')
    def test_08_invalid_image_digest(self):
        with self.assertRaises(ValueError):L.image_check('quay.io/coreos/etcd@sha256:'+'0'*64)
    def test_09_no_fake_registry(self):
        with self.assertRaises(ValueError):L.image_check('evil.example/etcd@sha256:'+'1'*64)
    def test_10_prepare_verify(self):
        self.setup_lab();self.assertEqual(L.verify(self.path,True)['status'],'PASS')
    def test_11_refuse_overwrite(self):
        self.setup_lab()
        with self.assertRaises(ValueError):L.prepare(self.path,IMG)
    def test_12_three_data_dirs(self):
        self.setup_lab();self.assertTrue(all((self.path/'data'/n).is_dir() for n in L.NODES))
    def test_13_reject_nonempty_before_start(self):
        self.setup_lab();(self.path/'data/etcd-a/member').write_text('nonempty')
        with self.assertRaises(ValueError):L.verify(self.path,True)
    def test_14_verify_existing_without_empty_requirement(self):
        self.setup_lab();(self.path/'data/etcd-a/member').write_text('nonempty')
        self.assertEqual(L.verify(self.path,False)['status'],'PASS')
    def test_15_tampered_compose(self):
        self.setup_lab();p=self.path/'compose.phase87.json';d=json.loads(p.read_text());d['services']['etcd-a']['ports']=['2379:2379'];p.write_text(json.dumps(d))
        with self.assertRaises(ValueError):L.verify(self.path)
    def test_16_tampered_manifest(self):
        self.setup_lab();p=self.path/'manifest.json';d=json.loads(p.read_text());d['safety']['production']='READY';p.write_text(json.dumps(d))
        with self.assertRaises(ValueError):L.verify(self.path)
    def test_17_bad_ca(self):
        self.setup_lab();(self.path/'tls/ca.crt').write_text('bad')
        with self.assertRaises(ValueError):L.verify(self.path)
    def test_18_bad_private_key(self):
        self.setup_lab();(self.path/'tls/etcd-a.key').write_bytes((self.path/'tls/etcd-b.key').read_bytes())
        with self.assertRaises(ValueError):L.verify(self.path)
    def test_19_bad_leaf_ca(self):
        self.setup_lab();(self.path/'tls/etcd-a.crt').write_bytes((self.path/'tls/etcd-b.crt').read_bytes());(self.path/'tls/etcd-a.key').write_bytes((self.path/'tls/etcd-b.key').read_bytes())
        with self.assertRaises(ValueError):L.verify(self.path)
    def test_20_no_production(self):self.assertEqual(L.safety()['production'],'BLOCKED')
    def test_21_no_ha(self):self.assertEqual(L.safety()['ha'],'NOT_PROVEN')
    def test_22_no_fencing(self):self.assertFalse(L.safety()['external_fencing_executed'])
    def test_23_not_independent(self):self.assertFalse(L.safety()['independent_physical_hosts_proven'])
    def test_24_start_requires_empty(self):
        self.setup_lab();(self.path/'data/etcd-a/member').write_text('x')
        with patch.object(L,'checked_run') as cmd:
            with self.assertRaises(ValueError):L.start(self.path)
            cmd.assert_not_called()
    def test_25_start_command_scoped(self):
        self.setup_lab()
        with patch.object(L,'checked_run',return_value='') as cmd:
            r=L.start(self.path)
            self.assertEqual(cmd.call_count,2);self.assertEqual(cmd.call_args_list[1].args[0][-3:],['up','-d','--no-build']);self.assertFalse(r['independent_physical_hosts_proven'])
    def test_26_mock_observe(self):
        self.setup_lab()
        i=[0]
        def fake(argv,timeout=30):
            j=i[0];i[0]+=1
            if j<6:
                node=j//2
                if j%2==0:
                    return json.dumps([{'Status':{'header':{'cluster_id':'101','member_id':str(node+1)},'leader':'1'}}])
                return json.dumps({'header':{'cluster_id':'101','member_id':str(node+1)}})
            return json.dumps({'members':[{'ID':'1'},{'ID':'2'},{'ID':'3'}]})
        with patch.object(L,'checked_run',side_effect=fake) as cmd:
            x=L.observe(self.path);self.assertEqual(x['status'],'LIVE_SINGLE_DOCKER_HOST_ETCD_BASELINE_OBSERVED');self.assertEqual(cmd.call_count,7)
    def test_27_mock_mismatch_rejected(self):
        self.setup_lab();i=[0]
        def fake(argv,timeout=30):
            j=i[0];i[0]+=1
            if j<6:
                node=j//2
                if j%2==0:return json.dumps([{'Status':{'header':{'cluster_id':str(node),'member_id':str(node+1)},'leader':'1'}}])
                return json.dumps({'header':{}})
            return json.dumps({'members':[{}, {}, {}]})
        with patch.object(L,'checked_run',side_effect=fake):
            with self.assertRaises(ValueError):L.observe(self.path)
    def test_28_no_secret_read_value(self):
        self.setup_lab();i=[0];args=[]
        def fake(argv,timeout=30):
            args.append(argv);j=i[0];i[0]+=1
            if j<6:
                node=j//2
                if j%2==0:return json.dumps([{'Status':{'header':{'cluster_id':'x','member_id':str(node+1)},'leader':'1'}}])
                return json.dumps({'header':{'revision':1}})
            return json.dumps({'members':[{}, {}, {}]})
        with patch.object(L,'checked_run',side_effect=fake):L.observe(self.path)
        self.assertEqual(sum('get' in x for x in args),3)
        self.assertTrue(all('--keys-only' in x for x in args if 'get' in x))
    def test_29_docker_not_called_during_prepare(self):
        with patch.object(L,'checked_run') as run:
            self.setup_lab();L.verify(self.path,True);run.assert_not_called()
    def test_30_cli_ack_for_start(self):
        q=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase87-lab.py'),'start','--lab-dir',str(self.path)],capture_output=True,text=True)
        self.assertNotEqual(q.returncode,0);self.assertIn('BLOCKED',q.stderr)
    def test_31_cli_validate(self):
        q=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase87-lab.py'),'validate'],capture_output=True,text=True)
        self.assertEqual(q.returncode,0,q.stderr);self.assertIn('NOT_PROVEN',q.stdout)
    def test_32_cli_rehearse(self):
        q=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase87-lab.py'),'rehearse','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(q.returncode,0,q.stderr);self.assertIn('PASS PHASE87_',q.stdout)
    def test_33_previous_phase_retained(self):self.assertTrue((ROOT/'milestones/phase86/runtime.py').exists())
    def test_34_no_public_compose_port(self):
        self.setup_lab();self.assertNotIn('"ports"',(self.path/'compose.phase87.json').read_text())
    def test_35_no_compose_auto_start_in_rehearse(self):
        self.assertNotIn('docker',L.prepare.__code__.co_names)
    def test_36_key_material_not_in_manifest(self):
        self.setup_lab();m=(self.path/'manifest.json').read_text();self.assertNotIn('-----BEGIN PRIVATE KEY-----',m)
    def test_37_strict_safety(self):
        self.setup_lab();m=json.loads((self.path/'manifest.json').read_text());self.assertFalse(m['safety']['production_ready'])
    def test_38_no_external_host_ports(self):
        c=L.compose_template(IMG);self.assertEqual(set(c),{'name','services','networks'})
    def test_39_ca_issued(self):
        self.setup_lab();self.assertIn('BEGIN CERTIFICATE',(self.path/'tls/ca.crt').read_text())
    def test_40_cert_not_shared_between_nodes(self):
        self.setup_lab();self.assertNotEqual((self.path/'tls/etcd-a.crt').read_bytes(),(self.path/'tls/etcd-b.crt').read_bytes())

if __name__=='__main__':unittest.main()
