import copy
import importlib.util
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
from milestones.phase79 import trust as t
from milestones.phase78 import network as tls
spec=importlib.util.spec_from_file_location('p79runner',ROOT/'scripts/run-phase79-hosttrust.py')
runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
spec78=importlib.util.spec_from_file_location('p78runner',ROOT/'scripts/run-phase78-crosshost.py')
runner78=importlib.util.module_from_spec(spec78);spec78.loader.exec_module(runner78)

class Phase79Tests(unittest.TestCase):
    def setUp(self):
        self.server=Ed25519PrivateKey.generate();self.client=Ed25519PrivateKey.generate()
        self.challenge='ab'*32;self.clientpin='1'*64;self.serverpin='2'*64
        self.req={'protocol':'phase79-mtls-readiness-v1','deployment':'testing','client_host':'node-client','server_host':'node-server','challenge':self.challenge,'nonce':'fa'*32,'time':t.stamp(),'client_cert_pin':self.clientpin,'mode':'READ_ONLY'}
        self.reply={'protocol':'phase79-mtls-readiness-v1','request_digest':t.digest(t.canonical(self.req)),'nonce':self.req['nonce'],'challenge':self.challenge,'server_host':'node-server','client_host':'node-client','server_cert_pin':self.serverpin,'result':'READ_ONLY_MUTUAL_AUTH','safety':t.SAFETY.copy(),'time':t.stamp()}
    def pair(self):
        a=t.sign(self.client,self.req);b=t.sign(self.server,self.reply)
        return ({'side':'server','status':'PASS','request':a,'reply':b,'client_tls_cert_verified':True,'mutual_tls_on_wire':True,**t.SAFETY},
                {'side':'client','status':'PASS','request':a,'reply':b,'server_tls_cert_verified':True,'mutual_tls_on_wire':True,**t.SAFETY})
    def verify(self,a,b,**kw):
        args={'server_signer_pin':t.fingerprint(self.server),'client_signer_pin':t.fingerprint(self.client),'challenge':self.challenge,'client_cert_pin':self.clientpin,'server_cert_pin':self.serverpin,'deployment':'testing'}
        args.update(kw);return t.verify_pair(a,b,**args)
    def test_local_signed_mtls(self):
        result=runner.lab_trial();self.assertEqual(result['status'],'SIGNED_NETWORK_RECEIPTS_MATCH');self.assertTrue(result['loopback_mtls_executed'])
    def test_local_does_not_claim_independence(self):self.assertFalse(runner.lab_trial()['independent_physical_hosts_proven'])
    def test_local_does_not_claim_pin_provenance(self):self.assertFalse(runner.lab_trial()['out_of_band_pins_verified'])
    def test_valid_signed_pair(self):self.assertEqual(self.verify(*self.pair())['status'],'SIGNED_NETWORK_RECEIPTS_MATCH')
    def test_wrong_server_pin(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),server_signer_pin='0'*64)
    def test_wrong_client_pin(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),client_signer_pin='0'*64)
    def test_wrong_tls_server_pin(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),server_cert_pin='f'*64)
    def test_wrong_tls_client_pin(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),client_cert_pin='f'*64)
    def test_challenge_mismatch(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),challenge='0'*64)
    def test_deployment_mismatch(self):
        with self.assertRaises(ValueError):self.verify(*self.pair(),deployment='wrong')
    def test_duplicate_hosts(self):
        self.req['server_host']='node-client';self.reply['server_host']='node-client';self.reply['request_digest']=t.digest(t.canonical(self.req))
        with self.assertRaises(ValueError):self.verify(*self.pair())
    def test_tampered_request(self):
        a,b=self.pair();a['request']['body']['mode']='WRITE'
        with self.assertRaises(ValueError):self.verify(a,b)
    def test_tampered_reply(self):
        a,b=self.pair();a['reply']['body']['result']='PROMOTION_ALLOWED'
        with self.assertRaises(ValueError):self.verify(a,b)
    def test_disagreeing_server_report(self):
        a,b=self.pair();a['reply']=copy.deepcopy(a['reply']);a['reply']['body']['nonce']='0'*64
        with self.assertRaises(ValueError):self.verify(a,b)
    def test_old_request_rejected(self):
        self.req['time']='2020-01-01T00:00:00Z'
        with self.assertRaises(ValueError):t.check_request(self.req,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge,client_cert_pin=self.clientpin)
    def test_future_request_rejected(self):
        self.req['time']='2099-01-01T00:00:00Z'
        with self.assertRaises(ValueError):t.check_request(self.req,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge,client_cert_pin=self.clientpin)
    def test_malformed_nonce_rejected(self):
        self.req['nonce']='abc'
        with self.assertRaises(ValueError):t.check_request(self.req,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge,client_cert_pin=self.clientpin)
    def test_unknown_request_field_rejected(self):
        self.req['unsafe']='ALLOW'
        with self.assertRaises(ValueError):t.check_request(self.req,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge,client_cert_pin=self.clientpin)
    def test_unsafe_reply_rejected(self):
        self.reply['safety']['production']='READY'
        with self.assertRaises(ValueError):t.check_reply(self.reply,self.req,server_cert_pin=self.serverpin)
    def test_wrong_digest_rejected(self):
        self.reply['request_digest']='0'*64
        with self.assertRaises(ValueError):t.check_reply(self.reply,self.req,server_cert_pin=self.serverpin)
    def test_no_fencing(self):self.assertFalse(runner.base()['external_fencing_executed'])
    def test_production_blocked(self):self.assertEqual(runner.base()['production'],'BLOCKED')
    def test_real_cross_host_not_inferred(self):self.assertFalse(runner.base()['cross_host_network_executed'])
    def test_three_member_topology_retained(self):self.assertTrue((ROOT/'milestones/phase78/topology-three-member.example.json').exists())
    def test_previous_phase_retained(self):self.assertTrue((ROOT/'milestones/phase77/readiness.py').exists())
    def test_public_bind_refused(self):
        with self.assertRaises(ValueError):runner.safe_private('0.0.0.0')
    def test_loopback_bind_refused(self):
        with self.assertRaises(ValueError):runner.safe_private('127.0.0.1')
    def test_private_bind_allowed(self):self.assertEqual(runner.safe_private('10.78.0.11'),'10.78.0.11')
    def test_overwrite_report_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.json';runner.save_report({'a':1},p)
            with self.assertRaises(ValueError):runner.save_report({'a':2},p)
    def test_offline_validate(self):
        self.assertEqual(runner.main(['validate']),0)
        data=json.loads(runner.REPORT.read_text());self.assertEqual(data['status'],'OFFLINE_PASS_RUNTIME_NOT_EXECUTED')
    def test_rehearse_ack_required(self):self.assertEqual(runner.main(['rehearse']),1)
    def test_key_fingerprint_distinct(self):self.assertNotEqual(t.fingerprint(self.server),t.fingerprint(self.client))
    def test_received_receipts_have_no_tls_private_keys(self):
        a,b=self.pair();self.assertNotIn('PRIVATE KEY',json.dumps([a,b]))
    def test_real_local_request_matches(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);server_pin,client_pin=runner78.demo_certs(root)
            sk,ck=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
            ctx=tls.server_context(root/'ca.crt',root/'server.crt',root/'server.key')
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1)
                results={};errors=[]
                def work():
                    try:results['s']=t.receive_once(listener,context=ctx,server_signing_key=sk,client_signer_pin=t.fingerprint(ck),client_cert_pin=client_pin,server_cert_pin=server_pin,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge)
                    except Exception as ex:errors.append(str(ex))
                thread=threading.Thread(target=work,daemon=True);thread.start()
                results['c']=t.probe(address='127.0.0.1',port=listener.getsockname()[1],dns_name='server.phase78.lab',ca=root/'ca.crt',cert=root/'client.crt',key=root/'client.key',client_signing_key=ck,server_signer_pin=t.fingerprint(sk),client_cert_pin=client_pin,server_cert_pin=server_pin,deployment='testing',client_host='node-client',server_host='node-server',challenge=self.challenge)
                thread.join(timeout=8)
                self.assertFalse(errors)
                self.assertEqual(t.verify_pair(results['s'],results['c'],server_signer_pin=t.fingerprint(sk),client_signer_pin=t.fingerprint(ck),challenge=self.challenge,client_cert_pin=client_pin,server_cert_pin=server_pin,deployment='testing')['status'],'SIGNED_NETWORK_RECEIPTS_MATCH')
if __name__=='__main__':unittest.main()
