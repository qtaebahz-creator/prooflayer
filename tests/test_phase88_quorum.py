"""Phase88 offline safety, negative gates, fake-docker behavioral tests."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch,call
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase88 import trial as T
from milestones.phase87 import lab as L
RUNNER=ROOT/'scripts/run-phase88-quorum.py'
IMG='gcr.io/etcd-development/etcd@sha256:'+'2'*64

class P88(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=pathlib.Path(self.t.name)
        self.lab=self.root/'lab'
        L.prepare(self.lab,IMG)
        self.report=self.root/'report.json'
    def inv(self,on=True):
        return {n:dict(node=n,container_id='id-'+n,running=on,image=IMG,project=L.PROJECT) for n in L.NODES}
    def states(self,nodes=L.NODES):
        d={n:{'cluster_id':123,'member_id':i+1,'leader_id':3,'raft_term':2,'linearizable_read':True} for i,n in enumerate(L.NODES)}
        return {n:d[n] for n in nodes}
    def cli(self,*args):
        return subprocess.run([sys.executable,str(RUNNER),*args],capture_output=True,text=True,timeout=30)
    def test_01_scope(self):
        self.assertEqual(T.policy()['production'],'BLOCKED')
    def test_02_no_fencing(self):
        self.assertFalse(T.policy()['external_fencing_executed'])
    def test_03_three_members(self):
        self.assertEqual(len(L.NODES),3)
    def test_04_bad_target(self):
        with self.assertRaises(ValueError):T.dry_run(self.lab,'postgres')
    def test_05_dry_run_no_docker(self):
        with patch.object(T,'run') as r:
            x=T.dry_run(self.lab,'etcd-a');r.assert_not_called()
        self.assertEqual(x['status'],'OFFLINE_PLAN_PASS_NO_DOCKER_CALLED')
    def test_06_run_requires_two_acks(self):
        x=self.cli('run','--lab-dir',str(self.lab),'--target','etcd-a','--report',str(self.report))
        self.assertNotEqual(x.returncode,0);self.assertIn('ack',x.stderr)
    def test_07_recover_requires_ack(self):
        x=self.cli('recover','--lab-dir',str(self.lab),'--target','etcd-a')
        self.assertNotEqual(x.returncode,0)
    def test_08_rehearse_requires_ack(self):
        x=self.cli('rehearse');self.assertNotEqual(x.returncode,0)
    def test_09_validate(self):
        x=self.cli('validate');self.assertEqual(x.returncode,0,x.stderr)
        self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',x.stdout)
    def test_10_rehearse(self):
        x=self.cli('rehearse','--ack-disposable');self.assertEqual(x.returncode,0,x.stderr)
        self.assertIn('NO_DOCKER_CALLED',x.stdout)
    def test_11_docker_inspect_wrong_label(self):
        obj={'Id':'id','State':{'Running':True},'Config':{'Image':IMG,'Labels':{'com.docker.compose.project':'someone-else','com.docker.compose.service':'etcd-a','prooflayer.scope':'disposable-phase87','prooflayer.production':'blocked'}}}
        with patch.object(T,'run',return_value=json.dumps([obj])):
            with self.assertRaisesRegex(ValueError,'identity'):T.docker_inspect('etcd-a')
    def test_12_wrong_safety_label(self):
        obj={'Id':'id','State':{'Running':True},'Config':{'Image':IMG,'Labels':{'com.docker.compose.project':L.PROJECT,'com.docker.compose.service':'etcd-a','prooflayer.scope':'external','prooflayer.production':'blocked'}}}
        with patch.object(T,'run',return_value=json.dumps([obj])):
            with self.assertRaisesRegex(ValueError,'safety'):T.docker_inspect('etcd-a')
    def test_13_bad_inspect_count(self):
        with patch.object(T,'run',return_value='[]'):
            with self.assertRaises(ValueError):T.docker_inspect('etcd-a')
    def test_14_running_gate(self):
        x=self.inv();x['etcd-b']['running']=False
        with patch.object(T,'docker_inspect',side_effect=lambda n:x[n]):
            with self.assertRaisesRegex(ValueError,'fully_running'):T.inventory(self.lab)
    def test_15_wrong_image(self):
        x=self.inv();x['etcd-a']['image']='bad'
        with patch.object(T,'docker_inspect',side_effect=lambda n:x[n]):
            with self.assertRaisesRegex(ValueError,'image_mismatch'):T.inventory(self.lab)
    def test_16_read_only_etcd_rejects_put(self):
        with self.assertRaisesRegex(ValueError,'read_only'):T.etcd('etcd-a',['put','a','b'])
    def test_17_read_only_etcd_rejects_delete(self):
        with self.assertRaises(ValueError):T.etcd('etcd-a',['del','a'])
    def test_18_observe_rejects_duplicate(self):
        with self.assertRaises(ValueError):T.observe(['etcd-a','etcd-a'])
    def test_19_observe_rejects_missing_header(self):
        with patch.object(T,'etcd',return_value=[{'Status':{}}]):
            with self.assertRaises(ValueError):T.observe(['etcd-a'])
    def test_20_observe_good_read_only(self):
        def reply(node,args):
            idx=L.NODES.index(node)+1
            if args==['endpoint','status']:
                return [{'Status':{'header':{'cluster_id':123,'member_id':idx},'leader':3,'raftTerm':2}}]
            return {'header':{'cluster_id':123,'member_id':idx}}
        with patch.object(T,'etcd',side_effect=reply):
            self.assertEqual(len(T.observe(L.NODES)),3)
    def test_21_observe_rejects_member_disagreement(self):
        def reply(node,args):
            idx=L.NODES.index(node)+1
            if args==['endpoint','status']:
                return [{'Status':{'header':{'cluster_id':123,'member_id':idx},'leader':3,'raftTerm':2}}]
            return {'header':{'cluster_id':123,'member_id':999}}
        with patch.object(T,'etcd',side_effect=reply):
            with self.assertRaisesRegex(ValueError,'read_member'):T.observe(['etcd-a'])
    def test_22_reject_learners(self):
        with patch.object(T,'etcd',return_value={'members':[{'ID':1},{'ID':2,'isLearner':True},{'ID':3}]}):
            with self.assertRaisesRegex(ValueError,'learner'):T.check_members('etcd-a')
    def test_23_stop_leader_refused_before_mutation(self):
        with patch.object(T,'inventory',return_value=self.inv()),patch.object(T,'verify_baseline',return_value=self.states()),patch.object(T,'run') as r:
            with self.assertRaisesRegex(ValueError,'refuse_stopping_leader'):T.trial(self.lab,'etcd-c',self.report)
            r.assert_not_called()
    def test_24_refuse_overwrite_report(self):
        self.report.write_text('anything')
        with self.assertRaisesRegex(ValueError,'report_exists'):T.trial(self.lab,'etcd-a',self.report)
    def test_25_single_follower_success(self):
        inv=self.inv();state=self.states()
        with patch.object(T,'inventory',return_value=inv),patch.object(T,'verify_baseline',side_effect=[state,state]),\
             patch.object(T,'run') as run,patch.object(T,'docker_inspect') as inspect,patch.object(T,'observe',return_value={n:state[n] for n in ('etcd-b','etcd-c')}):
            # During stop: stopped; during restart: same original container
            inspect.side_effect=[dict(inv['etcd-a'],running=False),inv['etcd-b'],inv['etcd-c'],dict(inv['etcd-a'],running=False)]
            x=T.trial(self.lab,'etcd-a',self.report,recovery_wait_seconds=0)
        self.assertEqual(x['status'],'SINGLE_FOLLOWER_LOSS_AND_RECOVERY_PASS')
        self.assertTrue(x['single_member_failure_tested'])
        self.assertEqual(len(x['events']),3)
        self.assertEqual(run.call_count,2)
        self.assertEqual(json.loads(self.report.read_text())['status'],x['status'])
    def test_26_auto_recovery_on_failure(self):
        inv=self.inv();state=self.states()
        with patch.object(T,'inventory',return_value=inv),patch.object(T,'verify_baseline',return_value=state),\
             patch.object(T,'run') as run,patch.object(T,'docker_inspect') as inspect,patch.object(T,'observe',side_effect=ValueError('read_failed')):
            inspect.side_effect=[dict(inv['etcd-a'],running=False),inv['etcd-b'],inv['etcd-c'],dict(inv['etcd-a'],running=False)]
            with self.assertRaisesRegex(ValueError,'read_failed'):T.trial(self.lab,'etcd-a',self.report,recovery_wait_seconds=0)
            self.assertEqual(run.call_count,2)
        self.assertEqual(json.loads(self.report.read_text())['status'],'FAILED_RECOVERY_REQUIRED')
    def test_27_recover_refuses_two_stopped(self):
        inv=self.inv();inv['etcd-b']['running']=False
        with patch.object(T,'inventory',return_value=inv),patch.object(T,'docker_inspect',side_effect=lambda n:inv[n]):
            with self.assertRaisesRegex(ValueError,'more_than_one'):T.recover(self.lab,'etcd-a')
    def test_28_recover_only_target(self):
        inv=self.inv();inv['etcd-a']['running']=False
        with patch.object(T,'inventory',return_value=inv),patch.object(T,'docker_inspect',side_effect=lambda n:inv[n]),patch.object(T,'run') as r:
            self.assertEqual(T.recover(self.lab,'etcd-a')['status'],'TARGET_START_REQUESTED')
            self.assertEqual(r.call_count,1)
            self.assertEqual(r.call_args.args[0][-2:],['start','etcd-a'])
    def test_29_no_production_in_report(self):
        self.assertFalse(T.policy()['production_ready'])
    def test_30_refuse_missing_plan(self):
        with self.assertRaises(ValueError):T.dry_run(self.root/'missing','etcd-a')
    def test_31_stop_scoped(self):
        argv=L.compose_argv(self.lab,['stop','--timeout','15','etcd-a'])
        self.assertNotIn('down',argv);self.assertNotIn('rm',argv)
        self.assertEqual(argv[-1],'etcd-a')
    def test_32_no_host_network_in_compose(self):
        c=L.compose_template(IMG)
        self.assertTrue(c['networks']['p87-internal']['internal'])
    def test_33_no_fencing_or_promotion(self):
        self.assertFalse(T.policy()['promotion_authorized'])
    def test_34_existing_data_supported(self):
        (self.lab/'data/etcd-b'/'member').mkdir()
        self.assertEqual(T.dry_run(self.lab,'etcd-b')['status'],'OFFLINE_PLAN_PASS_NO_DOCKER_CALLED')
    def test_35_bad_recovery_wait(self):
        with self.assertRaises(ValueError):T.trial(self.lab,'etcd-a',self.report,recovery_wait_seconds=-1)
    def test_36_cli_invalid_target(self):
        x=self.cli('dry-run','--lab-dir',str(self.lab),'--target','postgres')
        self.assertNotEqual(x.returncode,0)

if __name__=='__main__':unittest.main()
