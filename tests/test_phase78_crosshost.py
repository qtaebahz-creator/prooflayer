import copy
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

ROOT=Path(__file__).resolve().parents[1]
from milestones.phase78 import network as n
spec=importlib.util.spec_from_file_location('p78runner',ROOT/'scripts'/'run-phase78-crosshost.py')
runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
TOPO=json.loads((ROOT/'milestones/phase78'/'topology-three-member.example.json').read_text())

class Phase78Tests(unittest.TestCase):
    def test_topology_valid(self):self.assertEqual(n.validate_topology(TOPO)['majority'],2)
    def test_three_voters(self):self.assertEqual(n.validate_topology(TOPO)['voting_members'],3)
    def test_topology_mutation_block(self):
        t=copy.deepcopy(TOPO);t['fencing']='ENABLED'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_promotion_block(self):
        t=copy.deepcopy(TOPO);t['promotion']='ENABLED'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_production_block(self):
        t=copy.deepcopy(TOPO);t['production']='READY'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_two_members_rejected(self):
        t=copy.deepcopy(TOPO);t['members'].pop()
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_four_members_rejected(self):
        t=copy.deepcopy(TOPO);t['members'].append(t['members'][0])
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_duplicate_fault_domain_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['fault_domain']='rack-a'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_duplicate_ip_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['advertise_ip']='10.78.0.11'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_duplicate_peer_san_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['peer_dns_san']=t['members'][0]['peer_dns_san']
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_loopback_member_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['advertise_ip']='127.0.0.1'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_public_member_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['advertise_ip']='8.8.8.8'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_link_local_member_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['advertise_ip']='169.254.1.2'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_non_voting_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['voting']=False
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_same_client_peer_port_rejected(self):
        t=copy.deepcopy(TOPO);t['members'][1]['peer_port']=2379
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_unknown_topology_key_rejected(self):
        t=copy.deepcopy(TOPO);t['ha']='PROVEN'
        with self.assertRaises(ValueError):n.validate_topology(t)
    def test_listen_unspecified_rejected(self):
        with self.assertRaises(ValueError):runner._safe_private_bind('0.0.0.0')
    def test_listen_public_rejected(self):
        with self.assertRaises(ValueError):runner._safe_private_bind('8.8.8.8')
    def test_safe_private_bind(self):self.assertEqual(runner._safe_private_bind('10.78.0.11'),'10.78.0.11')
    def test_real_loopback_mtls(self):
        result=runner.lab_trial()
        for key in ('on_wire_mutual_tls','server_certificate_pinned','mutual_tls_client_pin_verified','fresh_nonce_echoed','no_application_mutation'):
            self.assertIs(result[key],True)
        self.assertFalse(result['separate_physical_hosts'])
    def test_crosshost_never_claimed(self):self.assertFalse(runner.lab_trial()['real_cross_host_network_executed'])
    def test_no_ha(self):self.assertEqual(runner.report_base()['ha'],'NOT_PROVEN')
    def test_no_production(self):self.assertEqual(runner.report_base()['production'],'BLOCKED')
    def test_no_fencing(self):self.assertIs(runner.report_base()['external_fencing_executed'],False)
    def test_previous_phase_preserved(self):self.assertTrue((ROOT/'milestones/phase77'/'readiness.py').exists())
    def test_digest_consistency(self):self.assertEqual(n.sha256(b'abc'),n.sha256(b'abc'))
    def test_wrong_server_pin_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);server_pin,client_pin=runner.demo_certs(base)
            ctx=n.server_context(base/'ca.crt',base/'server.crt',base/'server.key')
            with socket.socket() as server:
                server.bind(('127.0.0.1',0));server.listen(1)
                errors=[]
                def work():
                    try:n.receive_once(server,context=ctx,expected_client_sha256=client_pin,deployment='lab78',timeout=2)
                    except Exception as ex:errors.append(str(ex))
                thread=threading.Thread(target=work,daemon=True);thread.start()
                with self.assertRaises(ValueError):
                    n.probe(address='127.0.0.1',port=server.getsockname()[1],dns_name='server.phase78.lab',ca=base/'ca.crt',cert=base/'client.crt',key=base/'client.key',expected_server_sha256='0'*64,deployment='lab78',timeout=2)
                thread.join(timeout=3)
    def test_wrong_dns_san_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);_,client_pin=runner.demo_certs(base)
            ctx=n.server_context(base/'ca.crt',base/'server.crt',base/'server.key')
            with socket.socket() as server:
                server.bind(('127.0.0.1',0));server.listen(1)
                def work():
                    try:n.receive_once(server,context=ctx,expected_client_sha256=client_pin,deployment='lab78',timeout=2)
                    except Exception:pass
                thread=threading.Thread(target=work,daemon=True);thread.start()
                with self.assertRaises(Exception):
                    n.probe(address='127.0.0.1',port=server.getsockname()[1],dns_name='not-san.example',ca=base/'ca.crt',cert=base/'client.crt',key=base/'client.key',expected_server_sha256=n.pem_cert_sha256(base/'server.crt'),deployment='lab78',timeout=2)
                thread.join(timeout=3)
    def test_nonce_rejects_invalid(self):
        # Keep the Windows TLS client connected until the server has parsed
        # and rejected the malformed request. Closing immediately after send
        # can surface WinError 10054/SSLEOF before _receive returns, masking
        # the intended protocol validation (but not making it accept input).
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);_,client_pin=runner.demo_certs(base)
            ctx=n.server_context(base/'ca.crt',base/'server.crt',base/'server.key')
            with socket.socket() as server:
                server.bind(('127.0.0.1',0));server.listen(1)
                errors=[]
                completed=threading.Event()
                def work():
                    try:
                        n.receive_once(server,context=ctx,expected_client_sha256=client_pin,deployment='lab78',timeout=5)
                    except Exception as ex:
                        errors.append(str(ex))
                    finally:
                        completed.set()
                thread=threading.Thread(target=work,daemon=True);thread.start()
                with socket.create_connection(('127.0.0.1',server.getsockname()[1]),timeout=5) as raw:
                    with n.client_context(base/'ca.crt',base/'client.crt',base/'client.key').wrap_socket(raw,server_hostname='server.phase78.lab') as client:
                        n._send(client,{'deployment':'lab78','nonce':'short','action':'readiness'})
                        self.assertTrue(completed.wait(timeout=5),'server did not finish validating malformed nonce')
                        self.assertIn('invalid_readiness_request',errors)
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
    def test_wrong_client_pin_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);server_pin,_=runner.demo_certs(base)
            ctx=n.server_context(base/'ca.crt',base/'server.crt',base/'server.key')
            with socket.socket() as server:
                server.bind(('127.0.0.1',0));server.listen(1)
                errors=[]
                def work():
                    try:n.receive_once(server,context=ctx,expected_client_sha256='0'*64,deployment='lab78',timeout=2)
                    except Exception as ex:errors.append(str(ex))
                thread=threading.Thread(target=work,daemon=True);thread.start()
                with self.assertRaises((ConnectionError,OSError)):
                    n.probe(address='127.0.0.1',port=server.getsockname()[1],dns_name='server.phase78.lab',ca=base/'ca.crt',cert=base/'client.crt',key=base/'client.key',expected_server_sha256=server_pin,deployment='lab78',timeout=2)
                thread.join(timeout=3)
                self.assertTrue(any('untrusted_client_certificate_pin' in x for x in errors))

if __name__=='__main__':unittest.main()
