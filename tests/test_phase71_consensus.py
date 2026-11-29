"""Phase71 pure-Python unit tests; Docker quorum rehearsal is separate."""
import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import threading
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('prooflayer_phase71_registry',ROOT/'milestones/phase71'/'consensus_registry.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class FakeEtcd:
    """Deterministic CAS model, NOT evidence of real etcd consensus."""
    def __init__(self):self.data={};self.lock=threading.Lock();self.outage=False;self.drop_reply=False
    def call(self,path,body):
        with self.lock:
            if self.outage:raise m.Unavailable('quorum_lost')
            if path=='/v3/kv/range':
                value=self.data.get(body['key'])
                return {'count':'1','kvs':[{'value':value}]} if value is not None else {'count':'0'}
            assert path=='/v3/kv/txn'
            keys=[x['key'] for x in body['compare']]
            success=all(x not in self.data for x in keys)
            if success:
                for item in body['success']:
                    p=item['request_put'];self.data[p['key']]=p['value']
            if self.drop_reply:
                self.drop_reply=False
                raise m.Unavailable('response_dropped_after_commit')
            return {'succeeded':success}

class Phase71Tests(unittest.TestCase):
    def setUp(self):
        self.t=FakeEtcd();self.reg=m.ConsensusReplayRegistry(self.t)
        self.private=Ed25519PrivateKey.generate()
        self.exp={'request_id':'request-one','target_id':'sim-node-a','leader_epoch':71}
        self.trust={'test-key-1':{'public_key':m.evidence69.public_key_bytes(self.private),
                       'controller_id':'sim-controller','revoked':False,'not_before':900,'not_after':2000}}
        self.good=m.evidence69.make_simulated_evidence(self.private,request_id='request-one',
                   target_id='sim-node-a',leader_epoch=71,nonce='nonce-one',now=1000)
    def consume(self,envelope=None,expected=None):
        return self.reg.consume(envelope or self.good,expected or self.exp,self.trust,1000)
    def test_first_consume(self):self.assertEqual(self.consume(),m.ACCEPTED)
    def test_replay(self):
        self.consume();self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_reconcile_missing(self):self.assertEqual(self.reg.reconcile(self.good),'NOT_CONSUMED_OBSERVED')
    def test_reconcile_consumed(self):
        self.consume();self.assertEqual(self.reg.reconcile(self.good),'CONSUMED_OBSERVED_NO_AUTHORIZATION')
    def test_concurrent_single_winner(self):
        with ThreadPoolExecutor(max_workers=16) as pool: outcomes=list(pool.map(lambda _:self.consume(),range(16)))
        self.assertEqual(outcomes.count(m.ACCEPTED),1)
        self.assertEqual(outcomes.count('BLOCK_REPLAY'),15)
    def test_atomic_two_keys(self):
        self.consume();self.assertEqual(len(self.t.data),2)
    def test_same_request_different_nonce(self):
        self.consume()
        e=m.evidence69.make_simulated_evidence(self.private,request_id='request-one',nonce='other-nonce',target_id='sim-node-a',leader_epoch=71,now=1000)
        self.assertEqual(self.consume(e),'BLOCK_REPLAY')
    def test_same_nonce_different_request(self):
        self.consume()
        e=m.evidence69.make_simulated_evidence(self.private,request_id='request-two',nonce='nonce-one',target_id='sim-node-a',leader_epoch=71,now=1000)
        self.assertEqual(self.consume(e,{'request_id':'request-two','target_id':'sim-node-a','leader_epoch':71}),'BLOCK_REPLAY')
    def test_no_quorum_fails_closed(self):
        self.t.outage=True;self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_no_quorum_read_fails_closed(self):
        self.t.outage=True;self.assertEqual(self.reg.reconcile(self.good),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_recovery_preserves_consumed(self):
        self.consume();self.t.outage=True;self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.t.outage=False;self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_commit_ack_lost_is_unknown(self):
        self.t.drop_reply=True
        self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.assertEqual(self.reg.reconcile(self.good),'CONSUMED_OBSERVED_NO_AUTHORIZATION')
        self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_commit_ack_lost_and_quorum_lost(self):
        self.t.drop_reply=True;self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.t.outage=True;self.assertEqual(self.reg.reconcile(self.good),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.t.outage=False;self.assertEqual(self.reg.reconcile(self.good),'CONSUMED_OBSERVED_NO_AUTHORIZATION')
    def test_proto3_omitted_false_txn_replay(self):
        # Real etcd v3 gateway omits proto3 boolean field succeeded=false.
        self.assertEqual(self.consume(),m.ACCEPTED)
        original=self.t.call
        def omit_false(path,body):
            reply=original(path,body)
            if path=='/v3/kv/txn' and reply.get('succeeded') is False:
                return {'header':{'revision':'2'}}
            return reply
        self.t.call=omit_false
        self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_proto3_omitted_false_concurrency(self):
        original=self.t.call
        def omit_false(path,body):
            reply=original(path,body)
            if path=='/v3/kv/txn' and reply.get('succeeded') is False:
                return {'header':{'revision':'2'}}
            return reply
        self.t.call=omit_false
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.consume(),range(8)))
        self.assertEqual(results.count(m.ACCEPTED),1)
        self.assertEqual(results.count('BLOCK_REPLAY'),7)
    def test_missing_false_without_header_is_unknown(self):
        self.consume()
        self.t.call=lambda path,body: {} if path=='/v3/kv/txn' else {'count':'1','kvs':[{'value':'abc'}]}
        self.assertEqual(self.consume(),'BLOCK_UNKNOWN_COMMIT')
    def test_omitted_false_with_absent_bindings_fails_closed(self):
        self.t.call=lambda path,body: ({'header':{'revision':'2'}} if path=='/v3/kv/txn' else {'count':'0'})
        self.assertEqual(self.consume(),'BLOCK_INCONSISTENT_STATE')
    def test_omitted_false_with_quorum_loss_fails_closed(self):
        self.consume()
        original=self.t.call
        def failed_read(path,body):
            if path=='/v3/kv/txn':return {'header':{'revision':'2'}}
            raise m.Unavailable('no_quorum')
        self.t.call=failed_read
        self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_malformed_txn_never_accepted(self):
        self.t.call=lambda path,body: {'oops':1}
        self.assertEqual(self.consume(),'BLOCK_UNKNOWN_COMMIT')
    def test_corrupted_one_key_blocks(self):
        self.consume();self.t.data.pop(next(iter(self.t.data)))
        self.assertEqual(self.reg.reconcile(self.good),'BLOCK_INCONSISTENT_STATE')
    def test_conflicting_evidence_blocks(self):
        self.consume();one=next(iter(self.t.data));self.t.data[one]=base64.b64encode(b'{}').decode()
        self.assertEqual(self.reg.reconcile(self.good),'BLOCK_INCONSISTENT_STATE')
    def test_bad_signature_never_reaches_etcd(self):
        self.assertEqual(self.consume({'payload':self.good['payload'],'signature':'abc'}),'BLOCK_SIGNATURE')
        self.assertEqual(len(self.t.data),0)
    def test_wrong_target_blocks(self):
        self.assertEqual(self.consume(expected={**self.exp,'target_id':'other'}),'BLOCK_BINDING')
    def test_no_production_audience(self):
        bad={'payload':{**self.good['payload'],'audience':'production'},'signature':self.good['signature']}
        self.assertEqual(self.consume(bad),'BLOCK_SCOPE')
    def test_endpoint_allowlist(self):
        for url in ('https://example.com','http://127.0.0.1:2379','http://etcd1:2380'):
            with self.assertRaises(ValueError):m.Gateway(url)
    def test_endpoint_path_allowlist(self):
        with self.assertRaises(ValueError):m.Gateway().call('/v3/maintenance/defragment',{})
    def test_probe_uses_verified_crypto_image(self):
        compose=(ROOT/'milestones/phase71'/'compose.yml').read_text()
        probe=compose.split('  probe:',1)[1]
        self.assertIn('image: prooflayer-phase58-client:lab-v1',probe)
        self.assertNotIn('image: prooflayer-patroni:patched-v2',probe)
    def test_windows_utf8_subprocess_output(self):
        runner=(ROOT/'scripts'/'run-phase71-consensus.py').read_text()
        self.assertIn('encoding="utf-8"',runner)
        self.assertIn('errors="replace"',runner)
    def test_probe_dependency_smoke_and_scan(self):
        runner=(ROOT/'scripts'/'run-phase71-consensus.py').read_text()
        self.assertIn("'--network','none'",runner)
        self.assertIn("'prooflayer-phase58-client:lab-v1'",runner)
        self.assertIn("PHASE71_CRYPTO_SMOKE: PASS",runner)
    def test_no_host_ports(self):
        txt=(ROOT/'milestones/phase71'/'compose.yml').read_text()
        self.assertIn('internal: true',txt);self.assertNotIn('ports:',txt)
    def test_only_etcd_services_and_probe(self):
        txt=(ROOT/'milestones/phase71'/'compose.yml').read_text()
        self.assertIn('etcd1:',txt);self.assertIn('etcd2:',txt);self.assertIn('etcd3:',txt)
        self.assertNotIn('pg1:',txt);self.assertNotIn('fencing:',txt)
    def test_real_cli_requires_acknowledgements(self):
        txt=(ROOT/'scripts'/'run-phase71-consensus.py').read_text()
        for flag in ('ack-disposable','ack-security-scan','ack-stop-lab-etcd-majority','ack-delete-lab-volumes'):
            self.assertIn(flag,txt)
    def test_no_ha_production_claim(self):
        txt=(ROOT/'scripts'/'run-phase71-consensus.py').read_text()
        self.assertIn("'ha':'NOT_PROVEN'",txt);self.assertIn("'production':'BLOCKED'",txt)
    def test_phase70_retained(self):
        self.assertTrue((ROOT/'milestones/phase70'/'key_lifecycle.py').is_file())
    def test_phase69_retained(self):
        self.assertTrue((ROOT/'milestones/phase69'/'evidence.py').is_file())

if __name__=='__main__':unittest.main()
