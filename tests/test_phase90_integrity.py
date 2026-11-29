import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from milestones.phase90 import integrity as I
from milestones.phase87 import lab as L

IMAGE='gcr.io/etcd-development/etcd@sha256:'+'3'*64

class Phase90Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir=tempfile.TemporaryDirectory()
        cls.lab=pathlib.Path(cls.dir.name)/'lab'
        L.prepare(cls.lab,IMAGE)
    @classmethod
    def tearDownClass(cls):cls.dir.cleanup()
    def setUp(self):
        self.baseline={n:{'cluster_id':12,'member_id':i+1,'leader_id':3,'raft_term':2} for i,n in enumerate(L.NODES)}
        self.inventory={n:{'container_id':str(i+1),'running':True,'image':IMAGE} for i,n in enumerate(L.NODES)}
    def test_01_scope(self):self.assertEqual(I.policy()['production'],'BLOCKED')
    def test_02_no_ha(self):self.assertEqual(I.policy()['ha'],'NOT_PROVEN')
    def test_03_no_fencing(self):self.assertFalse(I.policy()['external_fencing_executed'])
    def test_04_no_promotion(self):self.assertFalse(I.policy()['promotion_authorized'])
    def test_05_dry(self):self.assertIn('OFFLINE_PLAN',I.dry_run(self.lab,'etcd-a')['status'])
    def test_06_bad_target(self):
        with self.assertRaises(ValueError):I.dry_run(self.lab,'other')
    def test_07_no_docker_dry(self):
        with patch.object(I.P,'run',side_effect=AssertionError('Docker called')):
            I.dry_run(self.lab,'etcd-a')
    def test_08_invalid_key(self):
        with self.assertRaises(ValueError):I._json_cmd('etcd-a','get','/some/real/key')
    def test_09_bad_value(self):
        with self.assertRaises(ValueError):I._json_cmd('etcd-a','put',I.PREFIX+'abc','secret')
    def test_10_invalid_action(self):
        with self.assertRaises(ValueError):I._json_cmd('etcd-a','delete',I.PREFIX+'abc')
    def test_11_command_allowlist(self):
        obj={'header':{'cluster_id':12,'member_id':1}}
        with patch.object(I.P,'run',return_value=json.dumps(obj)) as r:
            I._json_cmd('etcd-a','put',I.PREFIX+'abc','phase90-test-good')
        args=r.call_args.args[0]
        self.assertEqual(args[0:2],['docker','exec'])
        self.assertIn('/usr/local/bin/etcdctl',args)
        self.assertNotIn('del',args)
        self.assertNotIn('rm',args)
        self.assertNotIn('down',args)
    def test_12_missing_header(self):
        with patch.object(I.P,'run',return_value='{}'):
            with self.assertRaises(ValueError):I._json_cmd('etcd-a','get',I.PREFIX+'abc')
    def test_13_bad_json(self):
        with patch.object(I.P,'run',return_value='garbage'):
            with self.assertRaises(ValueError):I._json_cmd('etcd-a','get',I.PREFIX+'abc')
    def test_14_no_key_yet(self):
        with patch.object(I,'_json_cmd',return_value={'header':{'cluster_id':12,'member_id':1}}):
            self.assertIsNone(I.get_value('etcd-a',I.PREFIX+'abc',self.baseline))
    def test_15_valid_base64_value(self):
        key=I.PREFIX+'abc';value='phase90-test-something'
        obj={'header':{'cluster_id':12,'member_id':1},'kvs':[{'key':base64.b64encode(key.encode()).decode(),'value':base64.b64encode(value.encode()).decode()}]}
        with patch.object(I,'_json_cmd',return_value=obj):self.assertEqual(I.get_value('etcd-a',key,self.baseline),value)
    def test_16_wrong_returned_key(self):
        obj={'header':{'cluster_id':12,'member_id':1},'kvs':[{'key':base64.b64encode(b'wrong').decode(),'value':base64.b64encode(b'good').decode()}]}
        with patch.object(I,'_json_cmd',return_value=obj):
            with self.assertRaises(ValueError):I.get_value('etcd-a',I.PREFIX+'abc',self.baseline)
    def test_17_duplicate_kvs(self):
        obj={'header':{'cluster_id':12,'member_id':1},'kvs':[{},{}]}
        with patch.object(I,'_json_cmd',return_value=obj):
            with self.assertRaises(ValueError):I.get_value('etcd-a',I.PREFIX+'abc',self.baseline)
    def test_18_wrong_cluster(self):
        obj={'header':{'cluster_id':99,'member_id':1}}
        with patch.object(I,'_json_cmd',return_value=obj):
            with self.assertRaises(ValueError):I.get_value('etcd-a',I.PREFIX+'abc',self.baseline)
    def test_19_wrong_member(self):
        obj={'header':{'cluster_id':12,'member_id':19}}
        with patch.object(I,'_json_cmd',return_value=obj):
            with self.assertRaises(ValueError):I.get_value('etcd-a',I.PREFIX+'abc',self.baseline)
    def test_20_value_mismatch(self):
        with patch.object(I,'get_value',return_value='incorrect'):
            with self.assertRaises(ValueError):I.verify_all(I.PREFIX+'abc','expected',self.baseline)
    def test_21_successful_mocked_trial(self):
        state={n:True for n in L.NODES}; values={}
        def inspect(n):return {**self.inventory[n],'running':state[n]}
        def runner(argv,timeout=20):
            if 'stop' in argv:state[argv[-1]]=False
            if 'start' in argv:state[argv[-1]]=True
            return ''
        def get(node,key,baseline):return values.get(key)
        def put(node,key,val,baseline):values[key]=val
        with tempfile.TemporaryDirectory() as t:
            report=pathlib.Path(t)/'trial.json'
            with patch.object(I.P,'inventory',side_effect=lambda lab,require_all_running=True: {n:inspect(n) for n in L.NODES} if (not require_all_running or all(state.values())) else (_ for _ in ()).throw(ValueError('not_running'))),\
                 patch.object(I.P,'verify_baseline',return_value=self.baseline),\
                 patch.object(I.P,'docker_inspect',side_effect=inspect),\
                 patch.object(I.P,'run',side_effect=runner),\
                 patch.object(I.P,'observe',return_value={n:self.baseline[n] for n in L.NODES if n!='etcd-a'}),\
                 patch.object(I,'get_value',side_effect=get),\
                 patch.object(I,'put_test_value',side_effect=put):
                res=I.trial(self.lab,'etcd-a',report,recovery_wait_seconds=5)
            self.assertEqual(res['status'],'SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS')
            self.assertTrue(all(state.values()))
            self.assertEqual(len(values),1)
            self.assertNotIn(next(iter(values.values())),report.read_text())
            self.assertFalse((self.lab/'.phase90-active.lock').exists())
    def test_22_leader_stop_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(I.P,'inventory',return_value=self.inventory),patch.object(I.P,'verify_baseline',return_value=self.baseline):
                with self.assertRaises(ValueError):I.trial(self.lab,'etcd-c',pathlib.Path(d)/'trial.json')
    def test_23_existing_report_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'trial.json';p.write_text('{}')
            with self.assertRaises(ValueError):I.trial(self.lab,'etcd-a',p)
    def test_24_bad_wait(self):
        with self.assertRaises(ValueError):I.trial(self.lab,'etcd-a','not-made',recovery_wait_seconds=1)
    def test_25_lock_refuses_concurrent(self):
        lock=self.lab/'.phase90-active.lock';lock.write_text('other')
        try:
            with self.assertRaises(ValueError):I._lock(self.lab)
        finally:lock.unlink()
    def test_26_missing_success_report(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'report.json';p.write_text('{"phase":90,"status":"FAILED"}')
            with self.assertRaises(ValueError):I.inspect_key(self.lab,p)
    def test_27_inspect_integrity(self):
        key=I.PREFIX+'abc';value='phase90-test-good'
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'report.json';p.write_text(json.dumps(dict(phase=90,status='SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS',disposable_test_key=key,test_value_sha256=hashlib.sha256(value.encode()).hexdigest(),baseline=self.baseline)))
            with patch.object(I.P,'verify_baseline',return_value=self.baseline),patch.object(I,'get_value',return_value=value):
                self.assertEqual(I.inspect_key(self.lab,p)['status'],'RETAINED_TEST_KEY_VERIFIED_LIVE')
    def test_28_inspect_wrong_value(self):
        key=I.PREFIX+'abc';value='phase90-test-good'
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'report.json';p.write_text(json.dumps(dict(phase=90,status='SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS',disposable_test_key=key,test_value_sha256=hashlib.sha256(value.encode()).hexdigest(),baseline=self.baseline)))
            with patch.object(I.P,'verify_baseline',return_value=self.baseline),patch.object(I,'get_value',return_value='notgood'):
                with self.assertRaises(ValueError):I.inspect_key(self.lab,p)
    def test_29_ack_cli_required(self):
        r=subprocess.run([sys.executable,'scripts/run-phase90-integrity.py','run','--lab-dir',str(self.lab),'--target','etcd-a','--report','nosuch'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_30_rehearse_cli(self):
        r=subprocess.run([sys.executable,'scripts/run-phase90-integrity.py','rehearse','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('OFFLINE_REHEARSAL_PASS',r.stdout)
    def test_31_validate_cli(self):
        r=subprocess.run([sys.executable,'scripts/run-phase90-integrity.py','validate'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_32_dry_cli(self):
        r=subprocess.run([sys.executable,'scripts/run-phase90-integrity.py','dry-run','--lab-dir',str(self.lab),'--target','etcd-a'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_33_old_phase_kept(self):
        self.assertTrue(pathlib.Path('milestones/phase89/majority.py').exists())
        self.assertTrue(pathlib.Path('milestones/phase87/lab.py').exists())
    def test_34_never_delete_kv(self):
        text=pathlib.Path('milestones/phase90/integrity.py').read_text()
        self.assertNotIn("['del'",text)
        self.assertNotIn("['delete'",text)
    def test_35_stop_scoped(self):
        self.assertIn("['stop','--timeout','15',target]",pathlib.Path('milestones/phase90/integrity.py').read_text())
    def test_36_no_physical_claim(self):
        self.assertFalse(I.policy()['independent_physical_hosts_proven'])

if __name__=='__main__':unittest.main()
