"""Phase74 transport fault policy tests, no Docker required."""
import importlib.util
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import Mock

ROOT=Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0,str(ROOT))
from milestones.phase74 import transport,certificates
from milestones.phase73.recovery import scenario
from milestones.phase71.consensus_registry import b64,Unavailable,ConsensusReplayRegistry,_key,encode_json,evidence69
import hashlib
from milestones.phase72.security import SecureUnavailable,verify_certificate_bundle

class FakeTransport:
    def __init__(self):self.kv={};self.txns=0
    def call(self,path,body):
        if path=='/v3/kv/range':
            val=self.kv.get(body['key']);return {'kvs':[{'value':val}]} if val else {'count':0}
        if path=='/v3/kv/txn':
            self.txns+=1
            keys=[x['key'] for x in body['compare']]
            if any(x in self.kv for x in keys):return {'header':{'revision':'1'}}
            for write in body['success']:
                put=write['request_put'];self.kv[put['key']]=put['value']
            return {'succeeded':True}
        raise RuntimeError('wrong_path')
class DropAfterCommit:
    def __init__(self,db):self.db=db;self.dropped=0;self.digest=None
    def call(self,path,body):
        result=self.db.call(path,body)
        if path=='/v3/kv/txn' and result.get('succeeded'):
            self.dropped+=1;self.digest=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode('utf8')).hexdigest()
            raise SecureUnavailable('TRANSPORT_RESPONSE_UNAVAILABLE')
        return result
    def fault_status(self):return {'dropped':self.dropped,'committed_request_digest':self.digest}

class Phase74Tests(unittest.TestCase):
    def setUp(self):self.e,self.expected,self.trust=scenario('T74unit')
    def test_successful_disposable_transport_reconciliation(self):
        db=FakeTransport();result=transport.verify_transport_fault(self.e,self.expected,self.trust,1000,DropAfterCommit(db),db)
        self.assertTrue(result['replay_rejected']);self.assertEqual(db.txns,2)
    def test_no_commit_never_authorized(self):
        db=FakeTransport()
        class NoCommit:
            def call(self,*a):raise SecureUnavailable('connection_refused')
            def fault_status(self):return {'dropped':0}
        with self.assertRaises(AssertionError):transport.verify_transport_fault(self.e,self.expected,self.trust,1000,NoCommit(),db)
    def test_no_proxy_evidence_fails(self):
        db=FakeTransport()
        class Forged(DropAfterCommit):
            def fault_status(self):return {'dropped':0,'committed_request_digest':'a'*64}
        with self.assertRaises(AssertionError):transport.verify_transport_fault(self.e,self.expected,self.trust,1000,Forged(db),db)
    def test_proxy_digest_mismatch_rejected(self):
        db=FakeTransport()
        class Forged(DropAfterCommit):
            def fault_status(self):return {'dropped':1,'committed_request_digest':'a'*64}
        with self.assertRaises(AssertionError):transport.verify_transport_fault(self.e,self.expected,self.trust,1000,Forged(db),db)
    def test_conflicting_marker_rejected(self):
        db=FakeTransport()
        class Corrupt(DropAfterCommit):
            def call(self,path,body):
                try:return super().call(path,body)
                except SecureUnavailable:
                    for k in self.db.kv:self.db.kv[k]=b64('invalid')
                    raise
        with self.assertRaises(AssertionError):transport.verify_transport_fault(self.e,self.expected,self.trust,1000,Corrupt(db),db)
    def test_bad_signature_never_reaches_transport(self):
        db=FakeTransport();proxy=DropAfterCommit(db)
        self.e['signature']='bad'
        with self.assertRaises(AssertionError):transport.verify_transport_fault(self.e,self.expected,self.trust,1000,proxy,db)
        self.assertEqual(db.txns,0)
    def test_proxy_requires_explicit_endpoint(self):
        with self.assertRaises(ValueError):transport.FaultProxyTransport('/tmp','secret',endpoint='https://external:8443')
    def test_proxy_requires_token(self):
        with self.assertRaises(ValueError):transport.FaultProxyTransport('/tmp','')
    def test_proxy_uses_mtls_and_san(self):
        with tempfile.TemporaryDirectory() as d:
            certificates.generate(d)
            self.assertEqual(verify_certificate_bundle(*[(Path(d)/n).read_bytes() for n in ('ca.crt','server.crt','probe.crt','probe.key')]),'STATIC_TLS_POLICY_PASS_NOT_HANDSHAKE')
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            crt=x509.load_pem_x509_certificate((Path(d)/'server.crt').read_bytes())
            self.assertIn('p74-proxy',crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
            self.assertEqual(crt.subject.get_attributes_for_oid(NameOID.COMMON_NAME),[])
            proxy=transport.FaultProxyTransport(d,'mock-token')
            self.assertEqual(proxy.ctx.verify_mode,ssl.CERT_REQUIRED)
            self.assertTrue(proxy.ctx.check_hostname)
    def test_compose_no_host_ports(self):
        s=(ROOT/'milestones/phase74/compose.yml').read_text()
        self.assertNotIn('    ports:',s);self.assertIn('internal: true',s)
        self.assertIn('no-new-privileges:true',s)
    def test_compose_uses_disposable_services(self):
        s=(ROOT/'milestones/phase74/compose.yml').read_text()
        for svc in ('etcd1:','etcd2:','etcd3:','p74-proxy:','transport-probe:','session:'):self.assertIn(svc,s)
        self.assertNotIn('stonith',s.lower());self.assertNotIn('patroni:',s)
    def test_proxy_only_forwards_allowlisted_paths(self):
        s=(ROOT/'scripts/phase74-transport-proxy.py').read_text()
        self.assertIn("ALLOWED=('/v3/kv/txn', '/v3/kv/range')",s)
    def test_proxy_drops_real_tcp_connection(self):
        s=(ROOT/'scripts/phase74-transport-proxy.py').read_text()
        self.assertIn('self.connection.shutdown(socket.SHUT_RDWR)',s)
        self.assertIn("parsed.get('succeeded') is True",s)
    def test_proxy_upstream_tls_verification(self):
        s=(ROOT/'scripts/phase74-transport-proxy.py').read_text()
        self.assertIn('ssl.create_default_context',s)
        self.assertIn('ctx.check_hostname=True',s)
        self.assertIn('ctx.verify_mode=ssl.CERT_REQUIRED',s)
    def test_proxy_downstream_mtls(self):
        s=(ROOT/'scripts/phase74-transport-proxy.py').read_text()
        self.assertIn('ctx.load_verify_locations',s)
        self.assertIn('ctx.verify_mode=ssl.CERT_REQUIRED',s)
    def test_proxy_does_not_log_credentials(self):
        s=(ROOT/'scripts/phase74-transport-proxy.py').read_text()
        self.assertIn('def log_message(self,*args): pass',s)
    def test_phase73_remains(self):
        self.assertTrue((ROOT/'scripts/run-phase73-recovery.py').exists())
    def test_phase74_requires_acknowledgements(self):
        s=(ROOT/'scripts/run-phase74-transport.py').read_text()
        self.assertIn('all_disposable_lab_acknowledgements_required',s)
    def test_stage_requires_transport_probe(self):
        s=(ROOT/'scripts/run-phase74-transport.py').read_text()
        self.assertIn('missing_transport_probe_result',s)
    def test_no_production_claim(self):
        d=transport.decision()
        self.assertEqual(d['production'],'BLOCKED')
        self.assertEqual(d['ha'],'NOT_PROVEN')
        self.assertFalse(d['real_tcp_socket_interruption_executed'])
        self.assertFalse(d['real_network_packet_loss_executed'])
    def test_offline_validate_no_docker(self):
        import subprocess
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase74-transport.py'),'validate'],capture_output=True,text=True,cwd=ROOT,timeout=20)
        self.assertEqual(r.returncode,0,r.stderr+r.stdout)
        self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',r.stdout)
    def test_policy_prevents_plaintext(self):
        self.assertNotIn('http://etcd1:',(ROOT/'milestones/phase74/compose.yml').read_text())
    def test_real_local_tls_socket_closes_after_mock_upstream_ack(self):
        # Executes the real proxy Handler and its TLS socket shutdown without
        # contacting etcd or Docker. Backend success is a controlled fake.
        import http.server,threading,socket,importlib.util
        from unittest.mock import patch
        module_path=ROOT/'scripts/phase74-transport-proxy.py'
        spec=importlib.util.spec_from_file_location('p74_live_proxy',module_path)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        class FakeResponse:
            status=200
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def read(self,*a):return b'{"succeeded":true}'
        class FakeOpener:
            def open(self,*a,**kw):return FakeResponse()
        with tempfile.TemporaryDirectory() as d:
            certificates.generate(d)
            mod.CERT=Path(d)
            mod.STATE={'dropped':0,'forwarded':0,'committed_request_digest':None}
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(Path(d)/'server.crt'),str(Path(d)/'server.key'))
            ctx.load_verify_locations(cafile=str(Path(d)/'ca.crt'))
            ctx.verify_mode=ssl.CERT_REQUIRED
            srv=http.server.HTTPServer(('127.0.0.1',0),mod.Handler)
            srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
            srv.timeout=3
            t=__import__('threading').Thread(target=srv.handle_request,daemon=True)
            from unittest.mock import patch
            try:
                with patch.object(mod.urllib.request,'build_opener',return_value=FakeOpener()):
                    t.start()
                    clientctx=ssl.create_default_context(cafile=str(Path(d)/'ca.crt'))
                    clientctx.load_cert_chain(str(Path(d)/'probe.crt'),str(Path(d)/'probe.key'))
                    with socket.create_connection(('127.0.0.1',srv.server_port),timeout=3) as raw:
                        with clientctx.wrap_socket(raw,server_hostname='p74-proxy') as tls:
                            msg=b'{}'
                            tls.sendall(b'POST /v3/kv/txn HTTP/1.1\r\nHost: p74-proxy\r\nContent-Type: application/json\r\nAuthorization: test-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n'+msg)
                            try:reply=tls.recv(1024)
                            except (ssl.SSLError,OSError):reply=b''
                            self.assertEqual(reply,b'')
                self.assertEqual(mod.STATE['dropped'],1)
                self.assertEqual(mod.STATE['forwarded'],1)
                self.assertEqual(mod.STATE['committed_request_digest'],hashlib.sha256(b'{}').hexdigest())
            finally:
                t.join(4);srv.server_close()

    def test_no_private_credentials_in_report(self):
        d=transport.decision()
        self.assertNotIn('password',json.dumps(d).lower())

if __name__=='__main__':unittest.main()
