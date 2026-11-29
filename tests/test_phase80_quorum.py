"""Phase80 tests: offline signed snapshots; no etcd, Docker or network required."""
import copy, json, pathlib, subprocess, sys, tempfile, time, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase80 import evidence as e
RUN=ROOT/'scripts/run-phase80-quorum.py'

class Phase80Tests(unittest.TestCase):
    def setUp(self):
        self.topology=json.loads((ROOT/'milestones/phase80/topology.example.json').read_text())
        self.now=int(time.time());self.deployment='phase80lab'
        self.keys={n['id']:Ed25519PrivateKey.generate() for n in self.topology['members']}
        self.pins={h:e.key_pin(k.public_key()) for h,k in self.keys.items()}
        self.members=[{'ID':i+101,'name':n['id'],'peerURLs':['https://'+n['peer_dns_san']+':2380'],
            'clientURLs':['https://'+n['advertise_ip']+':2379'],'isLearner':False} for i,n in enumerate(self.topology['members'])]
        self.receipts=[]
        for i,n in enumerate(self.topology['members']):
            endpoint=self.members[i]['clientURLs'][0]
            status=[{'Endpoint':endpoint,'Status':{'header':{'cluster_id':999,'member_id':101+i,'raft_term':8},'leader':101}}]
            claim=e.observation(deployment=self.deployment,host=n['id'],endpoint=endpoint,status=status,
                member_list={'members':self.members},now=self.now)
            self.receipts.append(e.sign_claim(claim,self.keys[n['id']]))
    def assess(self,receipts=None,pins=None,topo=None,now=None):
        return e.evaluate(topo or self.topology,receipts if receipts is not None else self.receipts,
            pins if pins is not None else self.pins,now=self.now if now is None else now)
    def changed(self,i,key,value,resign=False):
        r=copy.deepcopy(self.receipts);r[i]['claim'][key]=value
        if resign:r[i]=e.sign_claim(r[i]['claim'],self.keys[r[i]['claim']['host']])
        return r
    def test_valid_three(self):self.assertEqual(self.assess()['status'],'SIGNED_READONLY_OBSERVATIONS_CONSISTENT')
    def test_no_ha_claim(self):
        a=self.assess();self.assertFalse(a['live_quorum_proven']);self.assertFalse(a['independent_physical_hosts_proven']);self.assertEqual(a['production'],'BLOCKED')
    def test_bad_signature(self):
        with self.assertRaises(ValueError):self.assess(self.changed(0,'leader_id',102))
    def test_wrong_pin(self):
        p=dict(self.pins);p['etcd-a']='0'*64
        with self.assertRaisesRegex(ValueError,'signer_pin_mismatch'):self.assess(pins=p)
    def test_missing_pin(self):
        p=dict(self.pins);p.pop('etcd-a')
        with self.assertRaises(ValueError):self.assess(pins=p)
    def test_duplicate_receipt(self):
        with self.assertRaises(ValueError):self.assess([self.receipts[0],self.receipts[0],self.receipts[2]])
    def test_missing_receipt(self):
        with self.assertRaises(ValueError):self.assess(self.receipts[:2])
    def test_extra_receipt(self):
        with self.assertRaises(ValueError):self.assess(self.receipts*2)
    def test_future_timestamp(self):
        with self.assertRaisesRegex(ValueError,'stale_or_future'):self.assess(self.changed(0,'observed_at',self.now+31,True))
    def test_stale_timestamp(self):
        with self.assertRaisesRegex(ValueError,'stale_or_future'):self.assess(self.changed(0,'observed_at',self.now-301,True))
    def test_cluster_mismatch(self):
        with self.assertRaisesRegex(ValueError,'cluster_mismatch'):self.assess(self.changed(0,'cluster_id',888,True))
    def test_leader_mismatch(self):
        with self.assertRaisesRegex(ValueError,'leader'):self.assess(self.changed(0,'leader_id',102,True))
    def test_raft_member_duplicate(self):
        with self.assertRaisesRegex(ValueError,'invalid_membership_claim'):self.assess(self.changed(0,'member_id',102,True))
    def test_member_views_disagree(self):
        vals=copy.deepcopy(self.receipts[0]['claim']['members']);vals[2]['peerURLs']=['https://wrong.example:2380']
        with self.assertRaises(ValueError):self.assess(self.changed(0,'members',vals,True))
    def test_bad_endpoint(self):
        with self.assertRaises(ValueError):self.assess(self.changed(0,'endpoint','https://10.78.0.99:2379',True))
    def test_http_refused(self):
        with self.assertRaises(ValueError):e.strict_private_endpoint('http://10.78.0.11:2379')
    def test_loopback_refused(self):
        with self.assertRaises(ValueError):e.strict_private_endpoint('https://127.0.0.1:2379')
    def test_public_refused(self):
        with self.assertRaises(ValueError):e.strict_private_endpoint('https://8.8.8.8:2379')
    def test_credentials_in_url_refused(self):
        with self.assertRaises(ValueError):e.strict_private_endpoint('https://user:pass@10.78.0.11:2379')
    def test_duplicate_fault_domain(self):
        obj=copy.deepcopy(self.topology);obj['members'][2]['fault_domain']='rack-a'
        with self.assertRaises(ValueError):e.validate_manifest(obj)
    def test_two_member_refused(self):
        obj=copy.deepcopy(self.topology);obj['members'].pop()
        with self.assertRaises(ValueError):e.validate_manifest(obj)
    def test_unsafe_fencing_refused(self):
        obj=copy.deepcopy(self.topology);obj['fencing']='ENABLED'
        with self.assertRaises(ValueError):e.validate_manifest(obj)
    def test_learner_refused(self):
        vals=copy.deepcopy(self.members);vals[0]['isLearner']=True
        with self.assertRaises(ValueError):e.observation(deployment=self.deployment,host='etcd-a',endpoint=vals[0]['clientURLs'][0],
            status=[{'Status':{'header':{'cluster_id':999,'member_id':101,'raft_term':8},'leader':101}}],member_list={'members':vals})
    def test_duplicate_member_refused(self):
        vals=copy.deepcopy(self.members);vals[2]['ID']=101
        with self.assertRaises(ValueError):e._members({'members':vals})
    def test_private_signing_key_required(self):
        with self.assertRaises(ValueError):e.private_from_pem(b'not-a-key')
    def test_unknown_claim_field(self):
        r=copy.deepcopy(self.receipts);r[0]['claim']['production_ready']=True;r[0]=e.sign_claim(r[0]['claim'],self.keys['etcd-a'])
        with self.assertRaises(ValueError):self.assess(r)
    def test_fake_promotion(self):
        with self.assertRaises(ValueError):self.assess(self.changed(0,'promotion_authorized',True,True))
    def test_fake_fencing(self):
        with self.assertRaises(ValueError):self.assess(self.changed(0,'fencing_executed',True,True))
    def test_fake_production(self):
        with self.assertRaises(ValueError):self.assess(self.changed(0,'production','READY',True))
    def test_status_missing(self):
        with self.assertRaises(ValueError):e.observation(deployment=self.deployment,host='etcd-a',endpoint=self.members[0]['clientURLs'][0],status=[],member_list={'members':self.members})
    def test_readonly_commands_only(self):
        s=RUN.read_text();self.assertIn("['endpoint','status']",s);self.assertIn("['member','list']",s)
        self.assertNotIn("['endpoint','health']",s);self.assertNotIn("['member','add']",s)
    def test_offline_validate(self):
        run=subprocess.run([sys.executable,str(RUN),'validate'],capture_output=True,text=True,cwd=ROOT)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
        self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',run.stdout)
    def test_offline_rehearse(self):
        run=subprocess.run([sys.executable,str(RUN),'rehearse','--ack-disposable'],capture_output=True,text=True,cwd=ROOT)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
        self.assertIn('PHASE80_QUORUM_PREFLIGHT: PASS',run.stdout)
        report=json.loads((ROOT/'milestones/phase80/local-reports/phase80-decision.json').read_text())
        self.assertFalse(report['real_three_host_quorum_proven'])
        self.assertEqual(report['fixture_rehearsal']['scenario'],'DISPOSABLE_SYNTHETIC_SIGNED_FIXTURES_NO_ETCD_RUNNING')
    def test_no_auto_collect(self):
        run=subprocess.run([sys.executable,str(RUN),'collect'],capture_output=True,text=True,cwd=ROOT)
        self.assertNotEqual(run.returncode,0)
    def test_previous_phase_retained(self):self.assertTrue((ROOT/'milestones/phase79/trust.py').is_file())
    def test_docs_safe(self):
        s=(ROOT/'docs/history/PHASE80_START_HERE.md').read_text()
        self.assertIn('does NOT deploy etcd',s)
        self.assertIn('out of band',s)

if __name__=='__main__':unittest.main()
