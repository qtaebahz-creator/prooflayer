"""Phase89 safety gates and modeled Docker interactions. No Docker required."""
import json,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase89 import majority as M
from milestones.phase87 import lab as L
RUNNER=ROOT/'scripts/run-phase89-quorum.py'
IMG='gcr.io/etcd-development/etcd@sha256:'+'2'*64
class P89(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.base=pathlib.Path(self.tmp.name);self.lab=self.base/'lab'
  L.prepare(self.lab,IMG);self.report=self.base/'live.json'
 def inv(self,running=True):return {n:dict(node=n,container_id='id-'+n,running=running,image=IMG,project=L.PROJECT) for n in L.NODES}
 def states(self,nodes=L.NODES):
  return {n:dict(cluster_id=123,member_id=i+1,leader_id=3,raft_term=2,linearizable_read=True)
          for i,n in enumerate(L.NODES) if n in nodes}
 def cli(self,*args):return subprocess.run([sys.executable,str(RUNNER),*args],capture_output=True,text=True,timeout=40)
 def test_policy(self):self.assertEqual(M.policy()['production'],'BLOCKED')
 def test_no_ha(self):self.assertEqual(M.policy()['ha'],'NOT_PROVEN')
 def test_no_fencing(self):self.assertFalse(M.policy()['external_fencing_executed'])
 def test_requires_two(self):
  for v in ([],['etcd-a'],['etcd-a','etcd-b','etcd-c']):
   with self.assertRaises(ValueError):M.check_targets(v)
 def test_duplicate_rejected(self):
  with self.assertRaises(ValueError):M.check_targets(['etcd-a','etcd-a'])
 def test_foreign_rejected(self):
  with self.assertRaises(ValueError):M.check_targets(['etcd-a','postgres'])
 def test_survivor(self):self.assertEqual(M.check_targets(['etcd-a','etcd-b']),'etcd-c')
 def test_dry_run_without_docker(self):
  with patch.object(M.P,'run') as r:
   x=M.dry_run(self.lab,['etcd-a','etcd-b']);r.assert_not_called()
  self.assertIn('NO_DOCKER_CALLED',x['status'])
 def test_bad_lab(self):
  with self.assertRaises(ValueError):M.dry_run(self.base/'missing',['etcd-a','etcd-b'])
 def test_ack_required(self):
  p=self.cli('run','--lab-dir',str(self.lab),'--targets','etcd-a','etcd-b','--report',str(self.report))
  self.assertNotEqual(p.returncode,0);self.assertIn('ack',p.stderr)
 def test_recover_ack_required(self):
  p=self.cli('recover','--lab-dir',str(self.lab),'--targets','etcd-a','etcd-b')
  self.assertNotEqual(p.returncode,0)
 def test_validate(self):
  p=self.cli('validate');self.assertEqual(p.returncode,0,p.stderr)
  self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',p.stdout)
 def test_rehearse(self):
  p=self.cli('rehearse','--ack-disposable');self.assertEqual(p.returncode,0,p.stderr)
  self.assertIn('NO_DOCKER_CALLED',p.stdout)
 def test_rehearse_ack(self):self.assertNotEqual(self.cli('rehearse').returncode,0)
 def test_cli_dry(self):
  p=self.cli('dry-run','--lab-dir',str(self.lab),'--targets','etcd-a','etcd-b')
  self.assertEqual(p.returncode,0,p.stderr)
 def test_leader_refused_without_mutation(self):
  with patch.object(M,'inspect_all',return_value=self.inv()),patch.object(M.P,'verify_baseline',return_value=self.states()),patch.object(M.P,'run') as r:
   with self.assertRaisesRegex(ValueError,'survivor_must_be_current_leader'):M.trial(self.lab,['etcd-a','etcd-c'],self.report)
   r.assert_not_called()
 def test_report_overwrite(self):
  self.report.write_text('old')
  with self.assertRaisesRegex(ValueError,'report_exists'):M.trial(self.lab,['etcd-a','etcd-b'],self.report)
 def test_invalid_wait(self):
  with self.assertRaisesRegex(ValueError,'invalid_recovery_wait'):M.trial(self.lab,['etcd-a','etcd-b'],self.report,recovery_wait_seconds=-1)
 def test_success_probe(self):
  obj={'header':{'cluster_id':123,'member_id':3}}
  process=subprocess.CompletedProcess([],0,stdout=json.dumps(obj),stderr='')
  with patch.object(M.subprocess,'run',return_value=process):self.assertEqual(M._linearizable_probe_once('etcd-c'),'SUCCESS')
 def test_timeout_probe(self):
  process=subprocess.CompletedProcess([],1,stdout='',stderr='Error: context deadline exceeded')
  with patch.object(M.subprocess,'run',return_value=process):self.assertEqual(M._linearizable_probe_once('etcd-c'),'QUORUM_TIMEOUT')
 def test_auth_not_quorum(self):
  process=subprocess.CompletedProcess([],1,stdout='',stderr='x509 certificate unknown; context deadline exceeded')
  with patch.object(M.subprocess,'run',return_value=process):
   with self.assertRaisesRegex(ValueError,'non_quorum'):M._linearizable_probe_once('etcd-c')
 def test_network_not_quorum(self):
  process=subprocess.CompletedProcess([],1,stdout='',stderr='connection refused')
  with patch.object(M.subprocess,'run',return_value=process):
   with self.assertRaises(ValueError):M._linearizable_probe_once('etcd-c')
 def test_unknown_not_quorum(self):
  process=subprocess.CompletedProcess([],1,stdout='',stderr='unknown error')
  with patch.object(M.subprocess,'run',return_value=process):
   with self.assertRaises(ValueError):M._linearizable_probe_once('etcd-c')
 def test_docker_timeout_not_quorum(self):
  with patch.object(M.subprocess,'run',side_effect=subprocess.TimeoutExpired([],11)):
   with self.assertRaisesRegex(ValueError,'host_timeout'):M._linearizable_probe_once('etcd-c')
 def test_success_with_secret_refused(self):
  process=subprocess.CompletedProcess([],0,stdout=json.dumps({'header':{},'kvs':[{'value':'secret'}]}),stderr='')
  with patch.object(M.subprocess,'run',return_value=process):
   with self.assertRaises(ValueError):M._linearizable_probe_once('etcd-c')
 def test_restore_only_targets(self):
  with patch.object(M.P,'_start_original') as s:
   x=M._restore(self.lab,['etcd-a','etcd-b'],self.inv())
   self.assertEqual(s.call_count,2)
   self.assertEqual(set(x),{'etcd-a','etcd-b'})
 def test_trial_success(self):
  initial=self.inv();baseline=self.states();alive={n:True for n in L.NODES};calls=[]
  def invoke(cmd,timeout=20):
   calls.append(cmd)
   # derive fixed target from final CLI parameter
   if 'stop' in cmd:alive[cmd[-1]]=False
   if 'start' in cmd:alive[cmd[-1]]=True
   return ''
  def inspect(n):return dict(initial[n],running=alive[n])
  def observe(nodes):return self.states(nodes)
  with patch.object(M,'inspect_all',side_effect=lambda lab,require_running=False: {n:inspect(n) for n in L.NODES}),\
       patch.object(M.P,'verify_baseline',return_value=baseline),\
       patch.object(M.P,'docker_inspect',side_effect=inspect),\
       patch.object(M.P,'observe',side_effect=observe),\
       patch.object(M.P,'run',side_effect=invoke),\
       patch.object(M,'_linearizable_probe_once',return_value='QUORUM_TIMEOUT') as probe:
   r=M.trial(self.lab,['etcd-a','etcd-b'],self.report)
  self.assertEqual(r['status'],'CONTROLLED_MAJORITY_LOSS_AND_RECOVERY_PASS')
  self.assertEqual(probe.call_count,2)
  self.assertTrue(all(alive.values()))
  self.assertEqual([e['stage'] for e in r['events']],['baseline','one_follower_stopped','majority_lost','restore_requested','recovered'])
  self.assertFalse(r['production_ready'])
 def test_trial_false_success_restores_both(self):
  initial=self.inv();baseline=self.states();alive={n:True for n in L.NODES}
  def invoke(cmd,timeout=20):
   if 'stop' in cmd:alive[cmd[-1]]=False
   if 'start' in cmd:alive[cmd[-1]]=True
   return ''
  def inspect(n):return dict(initial[n],running=alive[n])
  with patch.object(M,'inspect_all',side_effect=lambda lab,require_running=False: {n:inspect(n) for n in L.NODES}),\
       patch.object(M.P,'verify_baseline',return_value=baseline),\
       patch.object(M.P,'docker_inspect',side_effect=inspect),\
       patch.object(M.P,'observe',side_effect=lambda ns:self.states(ns)),\
       patch.object(M.P,'run',side_effect=invoke),\
       patch.object(M,'_linearizable_probe_once',side_effect=['SUCCESS','QUORUM_TIMEOUT']):
   with self.assertRaisesRegex(ValueError,'not_consistently_blocked'):M.trial(self.lab,['etcd-a','etcd-b'],self.report)
  r=json.loads(self.report.read_text())
  self.assertEqual(r['status'],'FAILED_RECOVERY_CHECK_REQUIRED')
  self.assertIn('emergency_restore_requested',[e['stage'] for e in r['events']]);self.assertTrue(all(alive.values()))
 def test_recover_survivor_stopped_refuses(self):
  inv=self.inv();inv['etcd-c']['running']=False
  with patch.object(M,'inspect_all',return_value=inv):
   with self.assertRaises(ValueError):M.recover(self.lab,['etcd-a','etcd-b'])
 def test_recover_returns_not_health(self):
  with patch.object(M,'inspect_all',return_value=self.inv()),patch.object(M,'_restore',return_value={'etcd-a':'START_REQUESTED','etcd-b':'START_REQUESTED'}):
   r=M.recover(self.lab,['etcd-a','etcd-b'])
  self.assertIn('HEALTH_NOT_PROVEN',r['status'])
 def test_no_mutation_commands_in_read_probe(self):
  with patch.object(M.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','deadline exceeded')) as p:
   M._linearizable_probe_once('etcd-c')
  args=p.call_args.args[0]
  self.assertIn('get',args);self.assertNotIn('put',args);self.assertNotIn('del',args)
 def test_no_docker_down_in_module(self):
  source=pathlib.Path(M.__file__).read_text()
  self.assertNotIn("['down'",source)
 def test_no_production_claim(self):self.assertEqual(M.policy()['production'],'BLOCKED')
if __name__=='__main__':unittest.main()
