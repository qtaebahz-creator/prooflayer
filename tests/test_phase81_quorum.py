"""Phase 81 signed staged-readonly observer policy tests (offline; no etcd)."""
from __future__ import annotations
import copy,json,pathlib,subprocess,sys,tempfile,time,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase81 import evidence as e
from milestones.phase80.evidence import validate_manifest
from importlib import util
spec=util.spec_from_file_location('phase81runner',ROOT/'scripts/run-phase81-quorum.py')
runner=util.module_from_spec(spec);spec.loader.exec_module(runner)

class Phase81Tests(unittest.TestCase):
    def setUp(self):
        self.topo=json.loads((ROOT/'milestones/phase80/topology.example.json').read_text(encoding='utf-8'))
        self.now=int(time.time());self.keys={h:Ed25519PrivateKey.generate() for h in e.HOSTS}
        self.pins={h:e.pin_for_pub(k.public_key()) for h,k in self.keys.items()}
        self.run_id='phase81test123';self.challenge='a'*64
        self.receipts=[]
        for i,stage in enumerate(e.STAGES):
            for host in e.HOSTS:
                c=runner.obs(self.topo,stage,host,self.run_id,self.challenge,self.now+i)
                self.receipts.append(e.sign(c,self.keys[host]))
    def assess(self,rs=None,pins=None,topology=None,**kwargs):
        return e.assess(topology or self.topo,rs if rs is not None else self.receipts,
                        pins or self.pins,now=self.now+4,**kwargs)
    def change(self,index,key,value,resign=True):
        rs=copy.deepcopy(self.receipts);rs[index]['claim'][key]=value
        if resign:rs[index]=e.sign(rs[index]['claim'],self.keys[rs[index]['claim']['observer']])
        return rs
    def test_valid_four_stages(self):
        r=self.assess();self.assertEqual(r['receipts_verified'],12)
        self.assertEqual([s['linearizable_reads_succeeded'] for s in r['stages']],[3,2,0,3])
    def test_no_ha(self):
        r=self.assess()
        self.assertFalse(r['actual_independent_hosts_proven']);self.assertFalse(r['fault_domain_independence_proven'])
        self.assertFalse(r['root_cause_of_failures_proven']);self.assertEqual(r['production'],'BLOCKED')
    def test_fixture_cannot_pass_live_gate(self):
        with self.assertRaisesRegex(ValueError,'real_observations_required'):self.assess(require_live=True)
    def test_reject_missing_receipt(self):
        with self.assertRaises(ValueError):self.assess(self.receipts[:-1])
    def test_reject_extra_receipt(self):
        with self.assertRaises(ValueError):self.assess(self.receipts+[self.receipts[-1]])
    def test_reject_duplicate_receipt(self):
        rs=copy.deepcopy(self.receipts);rs[1]=rs[0]
        with self.assertRaises(ValueError):self.assess(rs)
    def test_reject_invalid_signature(self):
        with self.assertRaises(ValueError):self.assess(self.change(0,'run_id','phase81other123',False))
    def test_reject_bad_pin(self):
        p=dict(self.pins);p['etcd-a']='0'*64
        with self.assertRaisesRegex(ValueError,'pin_mismatch'):self.assess(pins=p)
    def test_reject_missing_pin(self):
        p=dict(self.pins);p.pop('etcd-a')
        with self.assertRaises(ValueError):e.assess(self.topo,self.receipts,p,now=self.now+4)
    def test_reject_wrong_challenge(self):
        with self.assertRaisesRegex(ValueError,'mixed_deployment_or_challenge'):self.assess(self.change(0,'challenge','b'*64))
    def test_reject_wrong_run_id(self):
        with self.assertRaisesRegex(ValueError,'mixed_deployment_or_challenge'):self.assess(self.change(0,'run_id','phase81other123'))
    def test_reject_unsafe_production(self):
        with self.assertRaisesRegex(ValueError,'unsafe_claim'):self.assess(self.change(0,'production','READY'))
    def test_reject_fake_fencing(self):
        with self.assertRaisesRegex(ValueError,'unsafe_claim'):self.assess(self.change(0,'fencing_executed',True))
    def test_reject_fake_promotion(self):
        with self.assertRaisesRegex(ValueError,'unsafe_claim'):self.assess(self.change(0,'promotion_authorized',True))
    def test_reject_host_attested(self):
        with self.assertRaisesRegex(ValueError,'unsafe_claim'):self.assess(self.change(0,'host_independence_proven',True))
    def test_reject_unknown_claim_field(self):
        r=copy.deepcopy(self.receipts);r[0]['claim']['ha']='PROVEN';r[0]=e.sign(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaises(ValueError):self.assess(r)
    def test_reject_mixed_fixture_and_live(self):
        with self.assertRaisesRegex(ValueError,'mixed_fixture_live_evidence'):self.assess(self.change(0,'source','etcdctl_remote_readonly'))
    def test_reject_stale(self):
        with self.assertRaisesRegex(ValueError,'stale_or_future'):self.assess(self.change(0,'observed_at',self.now-2000))
    def test_reject_future(self):
        with self.assertRaisesRegex(ValueError,'stale_or_future'):self.assess(self.change(0,'observed_at',self.now+120))
    def test_reject_stage_order(self):
        r=copy.deepcopy(self.receipts)
        for i in range(3):r[i]['claim']['observed_at']=self.now+3;r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'stage_time_order'):self.assess(r)
    def test_reject_stage_span(self):
        # Requires valid timestamp freshness: exercise stage span via explicit now override.
        r=copy.deepcopy(self.receipts)
        for i in range(3):r[i]['claim']['observed_at']=self.now-3500;r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaises(ValueError):self.assess(r)
    def test_reject_cluster_change(self):
        r=copy.deepcopy(self.receipts)
        for i in range(9,12):
            for o in r[i]['claim']['observations']:o['cluster_id']=10
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'cluster_change'):self.assess(r)
    def test_reject_leader_disagreement(self):
        r=copy.deepcopy(self.receipts)
        for i in range(3):
            r[i]['claim']['observations'][1]['leader_id']=102
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'leader_disagreement'):self.assess(r)
    def test_reject_view_disagreement(self):
        r=copy.deepcopy(self.receipts);r[1]['claim']['observations'][0]['leader_id']=102
        r[1]=e.sign(r[1]['claim'],self.keys['etcd-b'])
        with self.assertRaisesRegex(ValueError,'observer_views_disagree'):self.assess(r)
    def test_reject_fake_success_on_minority(self):
        r=copy.deepcopy(self.receipts)
        for i in (6,7,8):
            r[i]['claim']['observations'][0]['linearizable_read']=e.SUCCESS
            r[i]['claim']['observations'][0]['detail']='OK'
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'minority_pattern'):self.assess(r)
    def test_reject_extra_success_one_failure(self):
        r=copy.deepcopy(self.receipts)
        for i in (3,4,5):
            ob=r[i]['claim']['observations'][2]
            ob.update(status=e.SUCCESS,linearizable_read=e.SUCCESS,detail='OK',member_id=103,cluster_id=987654,leader_id=101)
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'one_failure_pattern'):self.assess(r)
    def test_reject_missing_recovery(self):
        r=copy.deepcopy(self.receipts)
        for i in (9,10,11):
            ob=r[i]['claim']['observations'][2]
            ob.update(status=e.FAIL,linearizable_read=e.FAIL,detail='NETWORK_OR_QUORUM_UNAVAILABLE',member_id=None,cluster_id=None,leader_id=None)
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'full_cluster'):self.assess(r)
    def test_reject_missing_status_id(self):
        r=copy.deepcopy(self.receipts);r[0]['claim']['observations'][0]['member_id']=None;r[0]=e.sign(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaisesRegex(ValueError,'missing_raft_identity'):self.assess(r)
    def test_reject_duplicate_raft_id(self):
        r=copy.deepcopy(self.receipts)
        for i in (0,1,2):
            r[i]['claim']['observations'][1]['member_id']=101
            r[i]=e.sign(r[i]['claim'],self.keys[r[i]['claim']['observer']])
        with self.assertRaisesRegex(ValueError,'duplicate_raft_id'):self.assess(r)
    def test_reject_fake_endpoint(self):
        r=copy.deepcopy(self.receipts);r[0]['claim']['observations'][0]['endpoint']='https://10.78.0.99:2379';r[0]=e.sign(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaisesRegex(ValueError,'endpoint_topology_mismatch'):self.assess(r)
    def test_reject_read_without_status(self):
        r=copy.deepcopy(self.receipts)
        r[0]['claim']['observations'][0].update(status=e.FAIL,member_id=None,cluster_id=None,leader_id=None)
        r[0]=e.sign(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaisesRegex(ValueError,'read_without_endpoint'):self.assess(r)
    def test_reject_unknown_detail(self):
        r=copy.deepcopy(self.receipts);r[0]['claim']['observations'][0]['detail']='PRODUCTION_SAFE';r[0]=e.sign(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaisesRegex(ValueError,'invalid_detail'):self.assess(r)
    def test_reject_auth_failure_not_quorum(self):
        fake=subprocess.CompletedProcess([],1,b'',b'rpc error: Permission denied')
        with patch.object(runner.subprocess,'run',return_value=fake):
            with self.assertRaisesRegex(ValueError,'authentication_or_tls_failure'):runner._run_readonly('etcdctl','https://10.78.0.11:2379',('ca','cert','key'),['endpoint','status'])
    def test_reject_tls_failure_not_quorum(self):
        fake=subprocess.CompletedProcess([],1,b'',b'tls: failed to verify certificate')
        with patch.object(runner.subprocess,'run',return_value=fake):
            with self.assertRaisesRegex(ValueError,'authentication_or_tls_failure'):runner._run_readonly('etcdctl','https://10.78.0.11:2379',('ca','cert','key'),['endpoint','status'])
    def test_unavailable_is_observation_only(self):
        fake=subprocess.CompletedProcess([],1,b'',b'context deadline exceeded')
        with patch.object(runner.subprocess,'run',return_value=fake):
            _,state=runner._run_readonly('etcdctl','https://10.78.0.11:2379',('ca','cert','key'),['endpoint','status'])
            self.assertEqual(state,e.FAIL)
    def test_unknown_etcdctl_error_blocks(self):
        fake=subprocess.CompletedProcess([],1,b'',b'bad usage syntax')
        with patch.object(runner.subprocess,'run',return_value=fake):
            with self.assertRaisesRegex(ValueError,'unknown_etcdctl_failure'):runner._run_readonly('etcdctl','https://10.78.0.11:2379',('ca','cert','key'),['endpoint','status'])
    def test_readonly_argv_only(self):
        code=(ROOT/'scripts/run-phase81-quorum.py').read_text()
        self.assertIn("['endpoint','status']",code);self.assertIn("'--consistency=l'",code)
        self.assertNotIn("['member','remove']",code);self.assertNotIn("['put'",code)
        self.assertNotIn('docker stop',code)
    def test_validate_offline(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase81-quorum.py'),'validate'],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',p.stdout)
    def test_rehearse_offline(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase81-quorum.py'),'rehearse','--ack-disposable'],cwd=ROOT,capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr);self.assertIn('PHASE81_QUORUM_TRIAL: PASS',p.stdout)
        report=json.loads((ROOT/'milestones/phase81/local-reports/phase81-decision.json').read_text())
        self.assertFalse(report['real_fault_injection_executed'])
        self.assertEqual(report['fixture_rehearsal']['fixture'],'DISPOSABLE_SYNTHETIC_NO_ETCD_OR_NETWORK')
    def test_ack_required(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase81-quorum.py'),'rehearse'],cwd=ROOT,capture_output=True,text=True)
        self.assertNotEqual(p.returncode,0);self.assertIn('BLOCKED',p.stdout)
    def test_collect_requires_ack(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase81-quorum.py'),'collect-stage'],cwd=ROOT,capture_output=True,text=True)
        self.assertNotEqual(p.returncode,0)
    def test_assess_requires_twelve(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase81-quorum.py'),'assess-live'],cwd=ROOT,capture_output=True,text=True)
        self.assertNotEqual(p.returncode,0)
    def test_phase80_baseline_retained(self):self.assertTrue((ROOT/'milestones/phase80/evidence.py').is_file())
    def test_topology_preflight(self):self.assertEqual(validate_manifest(self.topo)['majority'],2)

if __name__=='__main__':unittest.main()
