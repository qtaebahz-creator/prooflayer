"""Phase 70 offline lifecycle and cross-process test matrix."""
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase70_tests_module',ROOT/'milestones/phase70'/'key_lifecycle.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Phase70Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'shared.sqlite'
        self.db=m.LocalSimulationLedger.initialize(self.path)
        self.first=Ed25519PrivateKey.generate()
        self.second=Ed25519PrivateKey.generate()
        self.third=Ed25519PrivateKey.generate()
        self.exp={'request_id':'r1','target_id':'sim-host-a','leader_epoch':70}
        self.assertEqual(self.db.enroll('k1','sim-controller',m.phase69.public_key_bytes(self.first),900,2000),'SIMULATED_KEY_ENROLLED')
        self.good=m.phase69.make_simulated_evidence(self.first,request_id='r1',target_id='sim-host-a',
            leader_epoch=70,nonce='n1',key_id='k1',now=1000)

    def evidence(self,private=None,key='k1',req='r2',nonce='n2',now=1000):
        return m.phase69.make_simulated_evidence(private or self.first,request_id=req,
            target_id='sim-host-a',leader_epoch=70,nonce=nonce,key_id=key,now=now)
    def consume(self,e=None,ex=None,now=1000):
        return self.db.verify_and_consume(e or self.good,ex or self.exp,now)

    def test_first_consume(self):self.assertEqual(self.consume(),m.SIMULATION_ACCEPTED)
    def test_replay(self):
        self.consume();self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_same_request_other_nonce(self):
        self.consume();self.assertEqual(self.consume(self.evidence(nonce='n3',req='r1')),'BLOCK_REPLAY')
    def test_same_nonce_other_request(self):
        self.consume();self.assertEqual(self.consume(self.evidence(nonce='n1',req='r5'),{'request_id':'r5','target_id':'sim-host-a','leader_epoch':70}),'BLOCK_REPLAY')
    def test_shared_local_connection(self):
        self.consume();self.assertEqual(m.LocalSimulationLedger(self.path).verify_and_consume(self.good,self.exp,1000),'BLOCK_REPLAY')
    def test_rotation(self):
        self.assertEqual(self.db.rotate('k1','k2','sim-controller',m.phase69.public_key_bytes(self.second),1005,2000),'SIMULATED_KEY_ROTATED')
        self.assertEqual(self.consume(now=1005),'BLOCK_TRUST_POLICY')
        self.assertEqual(self.consume(self.evidence(self.second,key='k2',req='r2',nonce='n2',now=1005),{'request_id':'r2','target_id':'sim-host-a','leader_epoch':70},1005),m.SIMULATION_ACCEPTED)
    def test_rotation_wrong_controller(self):
        self.assertEqual(self.db.rotate('k1','k2','wrong',m.phase69.public_key_bytes(self.second),1005,2000),'BLOCK_ROTATION_POLICY')
    def test_rotation_expired_old(self):
        self.assertEqual(self.db.rotate('k1','k2','sim-controller',m.phase69.public_key_bytes(self.second),2001,3000),'BLOCK_ROTATION_POLICY')
    def test_rotation_reuse(self):
        self.db.rotate('k1','k2','sim-controller',m.phase69.public_key_bytes(self.second),1005,2000)
        self.assertEqual(self.db.rotate('k2','k1','sim-controller',m.phase69.public_key_bytes(self.third),1006,2000),'BLOCK_KEY_REUSE')
    def test_rotation_atomic_failure(self):
        self.db.rotate('k1','k2','sim-controller',m.phase69.public_key_bytes(self.second),1005,2000)
        self.assertEqual(self.db.rotate('k2','k1','sim-controller',m.phase69.public_key_bytes(self.third),1006,2000),'BLOCK_KEY_REUSE')
        self.assertEqual(self.consume(self.evidence(self.second,key='k2',req='r2',nonce='n2',now=1006),{'request_id':'r2','target_id':'sim-host-a','leader_epoch':70},1006),m.SIMULATION_ACCEPTED)
    def test_revoke(self):
        self.assertEqual(self.db.revoke('k1',1001),'SIMULATED_KEY_REVOKED')
        self.assertEqual(self.consume(now=1001),'BLOCK_TRUST_POLICY')
    def test_revoke_unknown(self):self.assertEqual(self.db.revoke('missing',1001),'BLOCK_REVOCATION_POLICY')
    def test_revoke_twice(self):
        self.db.revoke('k1',1001);self.assertEqual(self.db.revoke('k1',1002),'BLOCK_REVOCATION_POLICY')
    def test_key_expired_at_consumption(self):self.assertEqual(self.consume(now=2000),'BLOCK_KEY_VALIDITY')
    def test_key_not_yet_valid(self):self.assertEqual(self.consume(now=899),'BLOCK_KEY_VALIDITY')
    def test_untrusted_key(self):
        e=self.evidence(self.second,key='new',req='r2');self.assertEqual(self.consume(e,{'request_id':'r2','target_id':'sim-host-a','leader_epoch':70}),'BLOCK_UNTRUSTED_KEY')
    def test_signature_tamper(self):
        v={'payload':{**self.good['payload'],'target_id':'sim-host-b'},'signature':self.good['signature']}
        self.assertEqual(self.consume(v,{'request_id':'r1','target_id':'sim-host-b','leader_epoch':70}),'BLOCK_SIGNATURE')
    def test_wrong_target(self):self.assertEqual(self.consume(ex={'request_id':'r1','target_id':'other','leader_epoch':70}),'BLOCK_BINDING')
    def test_epoch_binding(self):self.assertEqual(self.consume(ex={'request_id':'r1','target_id':'sim-host-a','leader_epoch':71}),'BLOCK_BINDING')
    def test_audience_scope(self):
        v={'payload':{**self.good['payload'],'audience':'production'},'signature':self.good['signature']}
        self.assertEqual(self.consume(v),'BLOCK_SCOPE')
    def test_provider_failed(self):
        v=m.phase69.make_simulated_evidence(self.first,key_id='k1',request_id='r1',target_id='sim-host-a',leader_epoch=70,nonce='n1',now=1000,outcome='FAILED')
        self.assertEqual(self.consume(v),'BLOCK_PROVIDER_STATE')
    def test_missing_file_fails_closed(self):
        self.path.unlink();self.assertEqual(self.consume(),'BLOCK_LEDGER')
    def test_bad_path_fails_closed(self):self.assertEqual(m.LocalSimulationLedger(':memory:').verify_and_consume(self.good,self.exp,1000),'BLOCK_LEDGER')
    def test_symlink_fails_closed(self):
        link=Path(self.tmp.name)/'symlink.sqlite'
        try:link.symlink_to(self.path)
        except (OSError,NotImplementedError):self.skipTest('symlink unavailable on host')
        self.assertEqual(m.LocalSimulationLedger(link).verify_and_consume(self.good,self.exp,1000),'BLOCK_LEDGER')
    def test_bad_enroll_boolean_time(self):
        self.assertEqual(self.db.enroll('k2','sim-controller',m.phase69.public_key_bytes(self.second),True,2000),'BLOCK_KEY_POLICY')
    def test_reuse_key_id(self):
        self.assertEqual(self.db.enroll('k1','sim-controller',m.phase69.public_key_bytes(self.second),1000,2000),'BLOCK_KEY_REUSE')
    def test_double_initialize(self):
        with self.assertRaises(ValueError):m.LocalSimulationLedger.initialize(self.path)
    def test_audit_valid(self):self.assertEqual(self.db.verify_audit(),'SIMULATED_AUDIT_CHAIN_VALID')
    def test_audit_tamper(self):
        # On Windows, a sqlite3.Connection context manager commits/rolls back
        # but DOES NOT close the connection. Explicit closing is essential:
        # TemporaryDirectory cleanup must not encounter WinError 32.
        with closing(sqlite3.connect(self.path)) as c:
            with c:
                c.execute("UPDATE audit SET action='FORGED' WHERE sequence=1")
        self.assertEqual(self.db.verify_audit(), 'BLOCK_AUDIT')
    def test_parallel_threads(self):
        with ThreadPoolExecutor(max_workers=8) as ex:results=list(ex.map(lambda _:self.consume(),range(8)))
        self.assertEqual(results.count(m.SIMULATION_ACCEPTED),1)
        self.assertEqual(results.count('BLOCK_REPLAY'),7)
    def test_concurrent_processes_same_file(self):
        fixture=Path(self.tmp.name)/'envelope.json'
        fixture.write_text(json.dumps(self.good),encoding='utf-8')
        script=ROOT/'scripts'/'phase70-consume-worker.py'
        with ThreadPoolExecutor(max_workers=4) as ex:
            def run(_):
                p=subprocess.run([sys.executable,str(script),str(self.path),str(fixture),'1000'],
                                 capture_output=True,text=True,timeout=45)
                return p.stdout.strip(),p.returncode
            results=list(ex.map(run,range(4)))
        self.assertEqual([x[0] for x in results].count(m.SIMULATION_ACCEPTED),1,results)
        self.assertEqual([x[0] for x in results].count('BLOCK_REPLAY'),3,results)
        self.assertEqual({x[1] for x in results},{0})
    def test_cli(self):
        output=Path(self.tmp.name)/'report.json'
        r=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase70-lifecycle.py'),'validate','--output',str(output)],
                         capture_output=True,text=True,timeout=20)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        d=json.loads(output.read_text())
        self.assertEqual(d['key_lifecycle'],'PASS')
        self.assertEqual(d['shared_local_replay_gate'],'PASS')
        self.assertFalse(d['real_distributed_consensus_executed'])
        self.assertEqual(d['production'],'BLOCKED')
    def test_decision(self):
        with tempfile.TemporaryDirectory() as td:r=m.decision(td)
        self.assertEqual(r['key_lifecycle'],'PASS')
        self.assertEqual(r['simulation_results']['replay'],'BLOCK_REPLAY')
    def test_retains_previous(self):
        for x in ('milestones/phase69/evidence.py','milestones/phase68/preflight.py','milestones/phase67/inventory-template.json','milestones/phase66/proposed-topology.json','milestones/phase65'):
            self.assertTrue((ROOT/x).exists(),x)
    def test_no_live_side_effects(self):
        s=(ROOT/'milestones/phase70'/'key_lifecycle.py').read_text()+(ROOT/'scripts'/'run-phase70-lifecycle.py').read_text()
        for token in ('subprocess.', 'requests.', 'socket.', 'docker ', 'paramiko', 'boto3', 'promote('):
            self.assertNotIn(token,s)
    def test_rotation_does_not_prove_attestation(self):
        with tempfile.TemporaryDirectory() as td:d=m.decision(td)
        self.assertFalse(d['independent_key_authority_attested'])
        self.assertFalse(d['external_fencing_executed'])
        self.assertFalse(d['real_promotion_authorized'])
    def test_no_production_flags(self):
        with tempfile.TemporaryDirectory() as td:d=m.decision(td)
        self.assertEqual(d['ha'],'NOT_PROVEN')
        self.assertFalse(d['production_ready'])
    def test_clock_bool_rejected(self):self.assertEqual(self.consume(now=True),'BLOCK_CLOCK')
    def test_new_key_future_invalid(self):
        self.db.enroll('k2','sim-controller',m.phase69.public_key_bytes(self.second),1500,2000)
        v=self.evidence(self.second,key='k2',req='r2',nonce='n2',now=1400)
        self.assertEqual(self.consume(v,{'request_id':'r2','target_id':'sim-host-a','leader_epoch':70},1400),'BLOCK_KEY_VALIDITY')

if __name__=='__main__':unittest.main()
