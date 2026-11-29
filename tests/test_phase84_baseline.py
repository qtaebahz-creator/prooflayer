import copy,importlib.util,json,tempfile,time,unittest
from pathlib import Path
from milestones.phase84.baseline import assess_baseline,expect_rejection
from milestones.phase80.evidence import validate_manifest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase84cli',ROOT/'scripts/run-phase84-baseline.py')
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
class Phase84Tests(unittest.TestCase):
 def setUp(self):
  self.now=int(time.time());self.topo=json.loads(cli.TOPO.read_text());self.rec,self.pins=cli.make_fixture(self.topo,self.now)
 def assess(self,rec=None,pins=None):return assess_baseline(self.topo,rec if rec is not None else self.rec,pins if pins is not None else self.pins,now=self.now)
 def test_valid(self):self.assertEqual(self.assess()['status'],'SIGNED_READONLY_BASELINE_CONSISTENT')
 def test_three(self):self.assertEqual(self.assess()['receipt_count'],3)
 def test_voting(self):self.assertEqual(self.assess()['voting_member_count_observed'],3)
 def test_not_ha(self):self.assertEqual(self.assess()['ha'],'NOT_PROVEN')
 def test_not_production(self):self.assertEqual(self.assess()['production'],'BLOCKED')
 def test_not_independent(self):self.assertFalse(self.assess()['independent_hosts_proven'])
 def test_no_fencing(self):self.assertFalse(self.assess()['fencing_executed'])
 def test_no_promotion(self):self.assertFalse(self.assess()['promotion_authorized'])
 def test_not_network(self):self.assertFalse(self.assess()['live_network_executed_by_assessor'])
 def test_reject_wrong_pin(self):
  p=dict(self.pins);p['etcd-a']='0'*64;self.assertTrue(expect_rejection(self.topo,self.rec,p,now=self.now))
 def test_reject_wrong_signature(self):
  r=copy.deepcopy(self.rec);r[0]['signature_hex']='0'*128;self.assertTrue(expect_rejection(self.topo,r,self.pins,now=self.now))
 def test_reject_bad_leader(self):
  r=copy.deepcopy(self.rec);r[0]['claim']['leader_id']=502;self.assertTrue(expect_rejection(self.topo,r,self.pins,now=self.now))
 def test_reject_cluster_change(self):
  r=copy.deepcopy(self.rec);r[0]['claim']['cluster_id']=9002;self.assertTrue(expect_rejection(self.topo,r,self.pins,now=self.now))
 def test_reject_stale(self):
  r=copy.deepcopy(self.rec);r[0]['claim']['observed_at']-=400;self.assertTrue(expect_rejection(self.topo,r,self.pins,now=self.now))
 def test_reject_window(self):
  # Valid signatures over reissued claims, but 70s window is too wide.
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  from milestones.phase80.evidence import sign_claim,key_pin
  k=Ed25519PrivateKey.generate();p=dict(self.pins);p['etcd-a']=key_pin(k.public_key())
  r=copy.deepcopy(self.rec);c=dict(r[0]['claim']);c['observed_at']=self.now-70;r[0]=sign_claim(c,k)
  self.assertTrue(expect_rejection(self.topo,r,p,now=self.now))
 def test_reject_duplicate(self):self.assertTrue(expect_rejection(self.topo,[self.rec[0],self.rec[0],self.rec[2]],self.pins,now=self.now))
 def test_reject_missing(self):self.assertTrue(expect_rejection(self.topo,self.rec[:2],self.pins,now=self.now))
 def test_reject_raft_term_disagree(self):
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  from milestones.phase80.evidence import sign_claim,key_pin
  k=Ed25519PrivateKey.generate();p=dict(self.pins);p['etcd-b']=key_pin(k.public_key())
  r=copy.deepcopy(self.rec);c=dict(r[1]['claim']);c['raft_term']=9;r[1]=sign_claim(c,k)
  self.assertTrue(expect_rejection(self.topo,r,p,now=self.now))
 def test_previous_retained(self):self.assertTrue((ROOT/'milestones/phase83/readiness.py').exists())
 def test_no_docker_commands(self):self.assertNotIn('docker compose up', (ROOT/'scripts/run-phase84-baseline.py').read_text())
 def test_cli_validate(self):self.assertEqual(cli.main(['validate']),0)
 def test_cli_rehearse(self):self.assertEqual(cli.main(['rehearse','--ack-disposable']),0)
 def test_cli_ack(self):self.assertEqual(cli.main(['rehearse']),1)
 def test_live_ack(self):
  self.assertEqual(cli.main(['assess-live','--topology','x','--pins','y','--receipt','a','--receipt','b','--receipt','c']),1)
 def test_cli_no_false_claim(self):self.assertFalse(cli.base()['real_three_host_quorum_executed'])
 def test_topology(self):self.assertEqual(validate_manifest(self.topo)['majority'],2)
