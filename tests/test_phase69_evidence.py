"""Real offline Ed25519 signature and persistent SQLite replay checks, no live fencing."""
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('pl69evidence',ROOT/'milestones/phase69'/'evidence.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Phase69Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.ledger=Path(self.tmp.name)/'ledger.sqlite'
        c=sqlite3.connect(self.ledger);m.initialize_ledger(c);c.close()
        self.private=Ed25519PrivateKey.generate()
        self.trust={'test-key-1':{'public_key':m.public_key_bytes(self.private),'controller_id':'sim-controller','revoked':False,'not_before':900,'not_after':2000}}
        self.expected=dict(request_id='req-001',target_id='sim-node-a',leader_epoch=11)
        self.envelope=m.make_simulated_evidence(self.private,now=1000,**self.expected)

    def verify(self,e=None,ex=None,tr=None,now=1000,path=None):
        return m.verify_and_consume(self.envelope if e is None else e,self.expected if ex is None else ex,self.trust if tr is None else tr,now,self.ledger if path is None else path)
    def test_valid_sign_and_consume(self):self.assertEqual(self.verify(),'VERIFIED_AND_CONSUMED_SIMULATION_ONLY')
    def test_replay_after_database_reopened(self):
        self.verify();self.assertEqual(self.verify(),'BLOCK_REPLAY')
    def test_duplicate_request_with_different_nonce(self):
        self.verify(); e=m.make_simulated_evidence(self.private,nonce='other',now=1000)
        self.assertEqual(self.verify(e),'BLOCK_REPLAY')
    def test_signature_tampering(self):
        e={'payload':{**self.envelope['payload'],'target_id':'sim-node-b'},'signature':self.envelope['signature']}
        self.assertEqual(self.verify(e,ex={**self.expected,'target_id':'sim-node-b'}),'BLOCK_SIGNATURE')
    def test_signature_wrong_key(self):
        other=Ed25519PrivateKey.generate();e=m.make_simulated_evidence(other,now=1000)
        self.assertEqual(self.verify(e),'BLOCK_SIGNATURE')
    def test_bad_signature_bytes(self):
        self.assertEqual(self.verify({'payload':self.envelope['payload'],'signature':m.b64(b'x'*64)}),'BLOCK_SIGNATURE')
    def test_unknown_key(self):self.assertEqual(self.verify(tr={}),'BLOCK_UNTRUSTED_KEY')
    def test_revoked_key(self):
        tr={'test-key-1':{**self.trust['test-key-1'],'revoked':True}}
        self.assertEqual(self.verify(tr=tr),'BLOCK_TRUST_POLICY')
    def test_wrong_controller(self):
        tr={'test-key-1':{**self.trust['test-key-1'],'controller_id':'other'}}
        self.assertEqual(self.verify(tr=tr),'BLOCK_TRUST_POLICY')
    def test_expired_signing_key(self):
        tr={'test-key-1':{**self.trust['test-key-1'],'not_after':999}}
        self.assertEqual(self.verify(tr=tr),'BLOCK_KEY_VALIDITY')
    def test_request_mismatch(self):self.assertEqual(self.verify(ex={**self.expected,'request_id':'other'}),'BLOCK_BINDING')
    def test_target_mismatch(self):self.assertEqual(self.verify(ex={**self.expected,'target_id':'other'}),'BLOCK_BINDING')
    def test_epoch_mismatch(self):self.assertEqual(self.verify(ex={**self.expected,'leader_epoch':12}),'BLOCK_BINDING')
    def test_future_evidence(self):self.assertEqual(self.verify(now=999),'BLOCK_FRESHNESS')
    def test_expired_evidence(self):self.assertEqual(self.verify(now=1030),'BLOCK_FRESHNESS')
    def test_unsigned_field_injection(self):
        self.assertEqual(self.verify({'payload':{**self.envelope['payload'],'extra':True},'signature':self.envelope['signature']}),'BLOCK_SCHEMA')
    def test_scope_rejects_real_promotion(self):
        self.assertEqual(self.verify({'payload':{**self.envelope['payload'],'audience':'production-promotion'},'signature':self.envelope['signature']}),'BLOCK_SCOPE')
    def test_mock_flag_required(self):
        self.assertEqual(self.verify({'payload':{**self.envelope['payload'],'simulated':False},'signature':self.envelope['signature']}),'BLOCK_SCOPE')
    def test_provider_not_off(self):
        e=m.make_simulated_evidence(self.private,now=1000,provider_state='ON')
        self.assertEqual(self.verify(e),'BLOCK_PROVIDER_STATE')
    def test_provider_failed(self):
        e=m.make_simulated_evidence(self.private,now=1000,outcome='FAILED')
        self.assertEqual(self.verify(e),'BLOCK_PROVIDER_STATE')
    def test_ledger_missing_fails_closed(self):
        self.assertEqual(self.verify(path=Path(self.tmp.name)/'missing.sqlite'),'BLOCK_LEDGER')
    def test_memory_ledger_rejected(self):self.assertEqual(self.verify(path=':memory:'),'BLOCK_LEDGER')
    def test_symlink_ledger_rejected(self):
        path=Path(self.tmp.name)/'link.sqlite'
        try:path.symlink_to(self.ledger)
        except (OSError,NotImplementedError):self.skipTest('symlink unavailable')
        self.assertEqual(self.verify(path=path),'BLOCK_LEDGER')
    def test_parallel_replay_only_one_winner(self):
        outcomes=[]; lock=threading.Lock()
        def work():
            result=self.verify()
            with lock:outcomes.append(result)
        threads=[threading.Thread(target=work) for _ in range(8)]
        for t in threads:t.start()
        for t in threads:t.join()
        self.assertEqual(outcomes.count('VERIFIED_AND_CONSUMED_SIMULATION_ONLY'),1)
        self.assertEqual(outcomes.count('BLOCK_REPLAY'),7)
    def test_clock_bool_rejected(self):self.assertEqual(self.verify(now=True),'BLOCK_CLOCK')
    def test_canonical_signature(self):
        self.assertEqual(m.canonical({'b':2,'a':1}),b'{"a":1,"b":2}')
        self.assertEqual(len(m.public_key_bytes(self.private)),32)
    def test_case_matrix(self):
        with tempfile.TemporaryDirectory() as td:
            r=m.decision(td)
        self.assertEqual(r['ed25519_signature_verification'],'PASS')
        self.assertEqual(r['persistent_replay_gate'],'PASS')
        self.assertFalse(r['real_promotion_authorized'])
        self.assertEqual(len(r['scenario_results']),13)
    def test_prior_phases_retained(self):
        for p in ('milestones/phase68/preflight.py','milestones/phase67/inventory-template.json','milestones/phase66/proposed-topology.json','milestones/phase65','milestones/phase64'):
            self.assertTrue((ROOT/p).exists(),p)
    def test_cli_generates_report(self):
        report=Path(self.tmp.name)/'decision.json'
        proc=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase69-evidence.py'),'validate','--output',str(report)],capture_output=True,text=True,timeout=30)
        self.assertEqual(proc.returncode,0,proc.stderr+proc.stdout)
        d=json.loads(report.read_text())
        self.assertEqual(d['production'],'BLOCKED')
        self.assertIn('PHASE69_SIGNED_EVIDENCE: PASS',proc.stdout)
    def test_no_external_side_effects(self):
        s=(ROOT/'milestones/phase69'/'evidence.py').read_text()+(ROOT/'scripts'/'run-phase69-evidence.py').read_text()
        for disallowed in ('subprocess.', 'requests.', 'socket.', 'docker ', 'boto3', 'paramiko', 'promote('):
            self.assertNotIn(disallowed,s)

if __name__=='__main__':unittest.main()
