"""Regression tests for Windows Phase87 entrypoint fix and safe existing-lab plan repair."""
import json, pathlib, tempfile, unittest, sys, subprocess
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase87 import lab as L
IMG='gcr.io/etcd-development/etcd@sha256:'+'1'*64
RUNNER=ROOT/'scripts/run-phase87-lab.py'

class Phase87Fix1Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.lab=pathlib.Path(self.temp.name)/'lab'
    def new(self):L.prepare(self.lab,IMG)
    def legacy(self,manual=False):
        self.new()
        cp=self.lab/'compose.phase87.json'
        c=L.compose_template(IMG,legacy=True)
        if manual:
            for node in L.NODES:c['services'][node]['entrypoint']=['/usr/local/bin/etcd']
        cp.write_text(json.dumps(c,indent=2),encoding='utf-8')
        mp=self.lab/'manifest.json';m=json.loads(mp.read_text());m['compose_sha256']=L.checksum(L.jsonbytes(L.compose_template(IMG,legacy=True)))
        mp.write_text(json.dumps(m),encoding='utf-8')
    def test_01_entrypoint_in_generated_compose(self):
        for s in L.compose_template(IMG)['services'].values():
            self.assertEqual(s['entrypoint'],['/usr/local/bin/etcd'])
            self.assertTrue(s['command'][0].startswith('--name='))
    def test_02_prepare_verify_pins_fixed(self):
        self.new();self.assertEqual(L.verify(self.lab)['status'],'PASS')
        m=json.loads((self.lab/'manifest.json').read_text())
        self.assertEqual(m['compose_sha256'],L.checksum(L.jsonbytes(L.compose_template(IMG))))
    def test_03_new_lab_refuses_unsafe_entrypoint(self):
        self.new();cp=self.lab/'compose.phase87.json';c=json.loads(cp.read_text());c['services']['etcd-a']['entrypoint']=['/bin/sh'];cp.write_text(json.dumps(c))
        with self.assertRaises(ValueError):L.verify(self.lab)
    def test_04_legacy_preview_no_write(self):
        self.legacy();cp=self.lab/'compose.phase87.json';mp=self.lab/'manifest.json';before=(cp.read_bytes(),mp.read_bytes())
        x=L.repair_existing(self.lab)
        self.assertEqual(x['status'],'REPAIR_AVAILABLE_NO_CHANGES')
        self.assertEqual(before,(cp.read_bytes(),mp.read_bytes()))
    def test_05_legacy_repair_preserves_data_and_tls(self):
        self.legacy();d=self.lab/'data/etcd-a'/'member';d.mkdir();(d/'snap').write_bytes(b'real-keep')
        tls={p.name:p.read_bytes() for p in (self.lab/'tls').iterdir()}
        with patch.object(L,'checked_run') as run:
            result=L.repair_existing(self.lab,apply=True)
            run.assert_not_called()
        self.assertEqual(result['status'],'EXISTING_LAB_PLAN_REPAIRED')
        self.assertEqual((d/'snap').read_bytes(),b'real-keep')
        self.assertEqual({p.name:p.read_bytes() for p in (self.lab/'tls').iterdir()},tls)
        self.assertEqual(L.verify(self.lab)['status'],'PASS')
    def test_06_manually_patched_compose_accepted(self):
        self.legacy(manual=True)
        self.assertEqual(L.repair_existing(self.lab,apply=True)['status'],'EXISTING_LAB_PLAN_REPAIRED')
        self.assertEqual(L.verify(self.lab)['status'],'PASS')
    def test_07_repeated_repair_safe(self):
        self.legacy(manual=True);L.repair_existing(self.lab,apply=True)
        self.assertEqual(L.repair_existing(self.lab,apply=True)['status'],'ALREADY_FIXED_NO_CHANGES')
    def test_08_refuse_unsafe_network_change(self):
        self.legacy(manual=True);p=self.lab/'compose.phase87.json';c=json.loads(p.read_text());c['services']['etcd-a']['ports']=['2379:2379'];p.write_text(json.dumps(c))
        with self.assertRaises(ValueError):L.repair_existing(self.lab,apply=True)
    def test_09_refuse_forged_manifest(self):
        self.legacy(manual=True);p=self.lab/'manifest.json';m=json.loads(p.read_text());m['safety']['production']='READY';p.write_text(json.dumps(m))
        with self.assertRaises(ValueError):L.repair_existing(self.lab,apply=True)
    def test_10_refuse_invalid_ca(self):
        self.legacy(manual=True);(self.lab/'tls/ca.crt').write_text('bad')
        with self.assertRaises(ValueError):L.repair_existing(self.lab,apply=True)
    def test_11_refuse_backup_overwrite(self):
        self.legacy(manual=True);(self.lab/'compose.phase87.pre-fix1.backup').write_text('existing')
        with self.assertRaisesRegex(ValueError,'backup_exists'):L.repair_existing(self.lab,apply=True)
    def test_12_cli_requires_ack_for_apply(self):
        self.legacy(manual=True)
        x=subprocess.run([sys.executable,str(RUNNER),'repair-existing','--lab-dir',str(self.lab),'--apply'],capture_output=True,text=True)
        self.assertNotEqual(x.returncode,0)
        self.assertIn('ack_required',x.stderr)
    def test_13_cli_preview_and_apply(self):
        self.legacy(manual=True)
        x=subprocess.run([sys.executable,str(RUNNER),'repair-existing','--lab-dir',str(self.lab)],capture_output=True,text=True)
        self.assertEqual(x.returncode,0,x.stderr);self.assertIn('REPAIR_AVAILABLE',x.stdout)
        y=subprocess.run([sys.executable,str(RUNNER),'repair-existing','--lab-dir',str(self.lab),'--apply','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(y.returncode,0,y.stderr);self.assertIn('REPAIRED',y.stdout)
    def test_14_error_shows_docker_context_without_secret(self):
        class R: returncode=1;stderr='OCI runtime create failed: exec: "--name=etcd-a": executable file not found';stdout=''
        with patch.object(L.subprocess,'run',return_value=R()):
            with self.assertRaises(L.DockerCommandError) as caught:L.checked_run(L.compose_argv(self.lab,['up','-d','--no-build']))
        self.assertIn('OCI runtime',str(caught.exception))
    def test_15_no_secrets_in_diagnostics(self):
        msg='authentication password=supersecret token=topsecret'
        safe=L._safe_docker_error(msg)
        self.assertNotIn('supersecret',safe);self.assertNotIn('topsecret',safe)
    def test_16_start_not_called_by_repair(self):
        self.legacy(manual=True)
        with patch.object(L.subprocess,'run') as run:
            L.repair_existing(self.lab,apply=True);run.assert_not_called()
    def test_17_no_external_ports_or_auto_restart(self):
        c=L.compose_template(IMG)
        self.assertTrue(c['networks']['p87-internal']['internal'])
        for v in c['services'].values():
            self.assertNotIn('ports',v);self.assertEqual(v['restart'],'no')
    def test_18_safety_claims_unchanged(self):
        s=L.safety();self.assertEqual(s['production'],'BLOCKED');self.assertEqual(s['ha'],'NOT_PROVEN');self.assertFalse(s['independent_physical_hosts_proven'])

if __name__=='__main__':unittest.main()
