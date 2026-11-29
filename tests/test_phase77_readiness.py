"""Phase 77 offline readiness controls (never assert HA)."""
import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase77 import readiness as r

class Phase77Tests(unittest.TestCase):
    def setUp(self):
        self.now=r.utc_now()
        self.ka=Ed25519PrivateKey.generate()
        self.kb=Ed25519PrivateKey.generate()
        self.challenge='a'*64
        self.ca='c'*64
        self.ta={'tls_cert_sha256':'1'*64,'tls_ca_sha256':self.ca,'tls_dns_san':'node-a'}
        self.tb={'tls_cert_sha256':'2'*64,'tls_ca_sha256':self.ca,'tls_dns_san':'node-b'}
        self.a=r.claim(self.ka,deployment_id='lab77',host_id='node-a',role='host-a',challenge=self.challenge,tls=self.ta,now=self.now)
        self.b=r.claim(self.kb,deployment_id='lab77',host_id='node-b',role='host-b',challenge=self.challenge,tls=self.tb,now=self.now)
        self.pina=r.digest(bytes.fromhex(self.a['public_key_hex']))
        self.pinb=r.digest(bytes.fromhex(self.b['public_key_hex']))
    def pair(self,a=None,b=None,**kwargs):
        return r.verify_pair(a or self.a,b or self.b,pin_a=kwargs.get('pin_a',self.pina),pin_b=kwargs.get('pin_b',self.pinb),challenge=kwargs.get('challenge',self.challenge),deployment_id=kwargs.get('deployment_id','lab77'),now=kwargs.get('now',self.now))
    def must_reject(self,a=None,b=None,**kwargs):
        with self.assertRaises(ValueError):self.pair(a,b,**kwargs)
    def resign(self,ev,key):
        ev['signature_hex']=key.sign(r.canonical(ev['claim'])).hex()
        return ev
    def test_valid_pair(self):self.assertEqual(self.pair()['status'],'OFFLINE_PAIR_EVIDENCE_VERIFIED')
    def test_no_ha_claim(self):
        v=self.pair();self.assertFalse(v['actual_network_mtls_tested']);self.assertFalse(v['independent_hosts_proven']);self.assertEqual(v['production'],'BLOCKED')
    def test_wrong_pin(self):self.must_reject(pin_a='0'*64)
    def test_missing_pin(self):self.must_reject(pin_a='')
    def test_tampered_role(self):
        a=copy.deepcopy(self.a);a['claim']['role']='host-b';self.must_reject(a=a)
    def test_tampered_host(self):
        a=copy.deepcopy(self.a);a['claim']['host_id']='fake';self.must_reject(a=a)
    def test_tampered_tls_hash(self):
        a=copy.deepcopy(self.a);a['claim']['tls_cert_sha256']='f'*64;self.must_reject(a=a)
    def test_tampered_challenge(self):
        a=copy.deepcopy(self.a);a['claim']['challenge']='b'*64;self.must_reject(a=a)
    def test_wrong_challenge(self):self.must_reject(challenge='b'*64)
    def test_wrong_deployment(self):self.must_reject(deployment_id='wrong')
    def test_duplicate_identity(self):
        b=copy.deepcopy(self.b);b['claim']['host_id']='node-a';self.resign(b,self.kb);self.must_reject(b=b)
    def test_duplicate_signer(self):
        b=r.claim(self.ka,deployment_id='lab77',host_id='node-b',role='host-b',challenge=self.challenge,tls=self.tb,now=self.now)
        self.must_reject(b=b,pin_b=self.pina)
    def test_duplicate_certificate(self):
        b=copy.deepcopy(self.b);b['claim']['tls_cert_sha256']='1'*64;self.resign(b,self.kb);self.must_reject(b=b)
    def test_different_ca(self):
        b=copy.deepcopy(self.b);b['claim']['tls_ca_sha256']='9'*64;self.resign(b,self.kb);self.must_reject(b=b)
    def test_wrong_role_order(self):self.must_reject(a=self.b,b=self.a,pin_a=self.pinb,pin_b=self.pina)
    def test_expired(self):self.must_reject(now=self.now+dt.timedelta(minutes=16))
    def test_future(self):self.must_reject(now=self.now-dt.timedelta(minutes=2))
    def test_oversized_ttl(self):
        a=copy.deepcopy(self.a);a['claim']['expires_at']=r.stamp(self.now+dt.timedelta(days=1));self.resign(a,self.ka);self.must_reject(a=a)
    def test_unsafe_production_claim(self):
        a=copy.deepcopy(self.a);a['claim']['safety']='PRODUCTION_READY';self.resign(a,self.ka);self.must_reject(a=a)
    def test_unexpected_claim_field(self):
        a=copy.deepcopy(self.a);a['claim']['production_ready']=True;self.resign(a,self.ka);self.must_reject(a=a)
    def test_missing_field(self):
        a=copy.deepcopy(self.a);del a['claim']['role'];self.resign(a,self.ka);self.must_reject(a=a)
    def test_bad_signature_length(self):
        a=copy.deepcopy(self.a);a['signature_hex']='12';self.must_reject(a=a)
    def test_wrong_tls_san(self):
        a=copy.deepcopy(self.a);a['claim']['tls_dns_san']='node-b';self.resign(a,self.ka);self.must_reject(a=a)
    def test_hash_deterministic(self):self.assertEqual(r.digest(r.canonical(self.a['claim'])),r.digest(r.canonical(dict(reversed(list(self.a['claim'].items()))))))
    def test_invalid_host(self):
        with self.assertRaises(ValueError):r.claim(self.ka,deployment_id='lab77',host_id='../../../secret',role='host-a',challenge=self.challenge,tls=self.ta)
    def test_invalid_challenge(self):
        with self.assertRaises(ValueError):r.claim(self.ka,deployment_id='lab77',host_id='node-a',role='host-a',challenge='abc',tls=self.ta)
    def test_write_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'token';r.safe_write(p,b'safe')
            with self.assertRaises(ValueError):r.safe_write(p,b'malicious')
            self.assertEqual(p.read_bytes(),b'safe')
    def test_validate_offline(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase77-readiness.py'),'validate'],capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,0,p.stderr);self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',p.stdout)
    def test_ack_required(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase77-readiness.py'),'rehearse'],capture_output=True,text=True,timeout=15)
        self.assertNotEqual(p.returncode,0);self.assertIn('BLOCKED',p.stdout)
    def test_rehearsal_separate_processes(self):
        p=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase77-readiness.py'),'rehearse','--ack-disposable'],capture_output=True,text=True,timeout=30)
        self.assertEqual(p.returncode,0,p.stderr)
        report=json.loads((ROOT/'milestones/phase77'/'local-reports'/'phase77-decision.json').read_text())
        self.assertTrue(report['signed_evidence_rehearsal']['separate_enrollment_processes'])
        self.assertFalse(report['independent_hosts']);self.assertFalse(report['real_network_mtls_executed'])
    def test_old_phase76_exists(self):self.assertTrue((ROOT/'milestones/phase76'/'metrics.py').exists())
    def test_topology_blocks_fencing(self):
        data=json.loads((ROOT/'milestones/phase77'/'topology-two-host.example.json').read_text())
        self.assertEqual(data['fencing'],'DISABLED');self.assertEqual(data['production'],'BLOCKED')
    def test_no_live_fencing_import(self):
        code=(ROOT/'scripts'/'run-phase77-readiness.py').read_text()
        self.assertNotIn('patronictl failover',code);self.assertNotIn('docker compose up',code)

if __name__=='__main__':unittest.main()
