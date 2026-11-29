"""Phase72 offline and contract tests. No Docker or real external network."""
import datetime as dt
from pathlib import Path
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
from milestones.phase71 import consensus_registry as m71
from milestones.phase72 import security as s
from milestones.phase72 import certificates as c

class FakeEtcd:
    def __init__(self):
        import threading
        self.lock=threading.Lock();self.data={};self.no_quorum=False;self.captured=[]
    def call(self,path,body):
        with self.lock:
            self.captured.append(path)
            if self.no_quorum:raise m71.Unavailable('quorum')
            if path=='/v3/kv/range':
                v=self.data.get(body['key'])
                return {'count':'0'} if v is None else {'count':'1','kvs':[{'value':v}]}
            if path=='/v3/kv/txn':
                ok=all(k['key'] not in self.data for k in body['compare'])
                if ok:
                    for item in body['success']:
                        put=item['request_put'];self.data[put['key']]=put['value']
                return {'succeeded':ok,'header':{'revision':'1'}}
            raise AssertionError('unexpected_method')

class Phase72SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.certdir=Path(cls.tmp.name)
        cls.generated=c.generate(cls.certdir)
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.underlying=FakeEtcd()
        self.key=Ed25519PrivateKey.generate()
        self.expected={'request_id':'phase72-req','target_id':'phase72-simulated-node','leader_epoch':72}
        self.good=m71.evidence69.make_simulated_evidence(self.key,request_id='phase72-req',nonce='phase72-nonce',target_id='phase72-simulated-node',leader_epoch=72,now=1000)
        self.trust={'test-key-1':{'public_key':m71.evidence69.public_key_bytes(self.key),'controller_id':'sim-controller','revoked':False,'not_before':900,'not_after':2000}}
    def consume(self,transport=None):return m71.ConsensusReplayRegistry(transport or self.underlying).consume(self.good,self.expected,self.trust,1000)
    def test_certificates_have_strict_chain_identifiers(self):
        from cryptography import x509
        d=self.certdir
        ca=x509.load_pem_x509_certificate((d/'ca.crt').read_bytes())
        issuer_id=ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        for name in ('server','probe','peer'):
            leaf=x509.load_pem_x509_certificate((d/(name+'.crt')).read_bytes())
            leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            authority=leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
            self.assertEqual(authority.key_identifier,issuer_id)

    def test_gateway_http_certificates_have_no_common_name(self):
        # etcd gRPC-Gateway does not support certificate-CN authentication.
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        for name in ('server','probe'):
            leaf=x509.load_pem_x509_certificate((self.certdir/(name+'.crt')).read_bytes())
            self.assertFalse(leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME))
            self.assertTrue(leaf.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME))
        server=x509.load_pem_x509_certificate((self.certdir/'server.crt').read_bytes())
        self.assertIn('etcd1',server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))

    def test_preflight_rejects_legacy_cn_client_certificate(self):
        # Reissue a test certificate with a CN and confirm fail-closed in preflight.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
        d=self.certdir
        ca=x509.load_pem_x509_certificate((d/'ca.crt').read_bytes())
        # Only preflight's CN gate is tested; no private CA key is retained.
        original=x509.load_pem_x509_certificate((d/'probe.crt').read_bytes())
        self.assertFalse(original.subject.get_attributes_for_oid(NameOID.COMMON_NAME))
        # A generated certificate with a forbidden CN is sufficient since the
        # preflight checks CN before any later leaf-signature validation.
        import datetime as dt
        now=dt.datetime.now(dt.timezone.utc)
        clientkey=serialization.load_pem_private_key((d/'probe.key').read_bytes(),password=None)
        malicious=(x509.CertificateBuilder()
          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'phase72-writer')]))
          .issuer_name(ca.subject).public_key(clientkey.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(now-dt.timedelta(minutes=1))
          .not_valid_after(now+dt.timedelta(hours=1))
          .sign(ec.generate_private_key(ec.SECP256R1()),hashes.SHA256()))
        with self.assertRaisesRegex(ValueError,'gateway_certificate_common_name_forbidden'):
            s.verify_certificate_bundle((d/'ca.crt').read_bytes(),(d/'server.crt').read_bytes(),malicious.public_bytes(serialization.Encoding.PEM),(d/'probe.key').read_bytes())

    def test_gateway_still_requires_client_certificates_and_rbac(self):
        compose=(ROOT/'milestones/phase72'/'compose.yml').read_text()
        self.assertIn('--client-cert-auth=true',compose)
        self.assertIn('--trusted-ca-file=',compose)
        self.assertIn("self._authenticate(username,password)",(ROOT/'milestones/phase72'/'security.py').read_text())
        self.assertIn("headers['Authorization']=token",(ROOT/'milestones/phase72'/'security.py').read_text())

    def test_tls_strict_socketless_handshake(self):
        # A real OpenSSL handshake through in-memory BIOs, no Docker/network.
        import ssl
        d=self.certdir
        server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(str(d/'server.crt'),str(d/'server.key'))
        server_ctx.load_verify_locations(cafile=str(d/'ca.crt'))
        server_ctx.verify_mode=ssl.CERT_REQUIRED
        client_ctx=ssl.create_default_context(cafile=str(d/'ca.crt'))
        client_ctx.load_cert_chain(str(d/'probe.crt'),str(d/'probe.key'))
        client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        c_in,c_out=ssl.MemoryBIO(),ssl.MemoryBIO()
        s_in,s_out=ssl.MemoryBIO(),ssl.MemoryBIO()
        c=client_ctx.wrap_bio(c_in,c_out,server_hostname='etcd1')
        server=server_ctx.wrap_bio(s_in,s_out,server_side=True)
        c_done=s_done=False
        for _ in range(20):
            if not c_done:
                try:c.do_handshake();c_done=True
                except ssl.SSLWantReadError:pass
            if not s_done:
                try:server.do_handshake();s_done=True
                except ssl.SSLWantReadError:pass
            data=c_out.read()
            if data:s_in.write(data)
            data=s_out.read()
            if data:c_in.write(data)
            if c_done and s_done:break
        self.assertTrue(c_done and s_done,'mTLS did not complete')
        self.assertIsNotNone(server.getpeercert())

    def test_certificate_generation(self):self.assertTrue((self.certdir/'ca.crt').is_file())
    def test_certificate_preflight(self):
        d=self.certdir
        self.assertEqual(s.verify_certificate_bundle((d/'ca.crt').read_bytes(),(d/'server.crt').read_bytes(),(d/'probe.crt').read_bytes(),(d/'probe.key').read_bytes()),'STATIC_TLS_POLICY_PASS_NOT_HANDSHAKE')
    def test_certificate_wrong_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        key=ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        d=self.certdir
        with self.assertRaisesRegex(ValueError,'client_key_mismatch'):
            s.verify_certificate_bundle((d/'ca.crt').read_bytes(),(d/'server.crt').read_bytes(),(d/'probe.crt').read_bytes(),key)
    def test_certificate_expired(self):
        d=self.certdir
        with self.assertRaisesRegex(ValueError,'certificate_outside_validity'):
            s.verify_certificate_bundle((d/'ca.crt').read_bytes(),(d/'server.crt').read_bytes(),(d/'probe.crt').read_bytes(),(d/'probe.key').read_bytes(),now=dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=4))
    def test_bad_pem(self):
        d=self.certdir
        with self.assertRaises(ValueError):s.verify_certificate_bundle(b'garbage',(d/'server.crt').read_bytes(),(d/'probe.crt').read_bytes(),(d/'probe.key').read_bytes())
    def test_cert_files_are_temporary(self):self.assertLess(len(list(self.certdir.iterdir())),15)
    def test_compose_policy(self):self.assertEqual(s.check_compose_policy((ROOT/'milestones/phase72'/'compose.yml').read_text()),'COMPOSE_TLS_POLICY_PASS_NOT_RUNTIME_PROOF')
    def test_no_host_ports(self):self.assertNotIn('ports:',(ROOT/'milestones/phase72'/'compose.yml').read_text())
    def test_compose_no_tls_fails(self):
        with self.assertRaises(ValueError):s.check_compose_policy((ROOT/'milestones/phase72'/'compose.yml').read_text().replace('--client-cert-auth=true','--client-cert-auth=false'))
    def test_compose_with_ports_fails(self):
        with self.assertRaisesRegex(ValueError,'host_port_exposure'):
            s.check_compose_policy((ROOT/'milestones/phase72'/'compose.yml').read_text()+'\n  ports:\n')
    def test_endpoint_allowlist(self):
        for endpoint in ('http://etcd1:2379','https://localhost:2379','https://etcd1:2380','https://evil.example'):
            with self.assertRaises(ValueError):s.AuthenticatedGateway(endpoint,self.certdir/'ca.crt',self.certdir/'probe.crt',self.certdir/'probe.key','phase72-writer','pw')
    def test_username_allowlist(self):
        with self.assertRaises(ValueError):s.AuthenticatedGateway('https://etcd1:2379',self.certdir/'ca.crt',self.certdir/'probe.crt',self.certdir/'probe.key','root','pw')
    def test_empty_password(self):
        with self.assertRaises(ValueError):s.AuthenticatedGateway('https://etcd1:2379',self.certdir/'ca.crt',self.certdir/'probe.crt',self.certdir/'probe.key','phase72-writer','')
    def test_drop_reply_after_real_commit(self):
        injected=s.DropFirstConfirmedResponse(self.underlying)
        self.assertEqual(self.consume(injected),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.assertEqual(m71.ConsensusReplayRegistry(self.underlying).reconcile(self.good),'CONSUMED_OBSERVED_NO_AUTHORIZATION')
        self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_drop_occurs_once(self):
        inject=s.DropFirstConfirmedResponse(self.underlying)
        self.consume(inject)
        self.assertTrue(inject.injected)
        self.assertEqual(self.consume(inject),'BLOCK_REPLAY')
    def test_no_response_drop_when_compare_failed(self):
        self.consume()
        inject=s.DropFirstConfirmedResponse(self.underlying)
        self.assertEqual(self.consume(inject),'BLOCK_REPLAY')
        self.assertFalse(inject.injected)
    def test_quorum_loss_fail_closed(self):
        self.underlying.no_quorum=True
        self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_reconcile_quorum_loss(self):
        self.underlying.no_quorum=True
        self.assertEqual(m71.ConsensusReplayRegistry(self.underlying).reconcile(self.good),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_quorum_recovery(self):
        self.consume();self.underlying.no_quorum=True
        self.assertEqual(self.consume(),'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.underlying.no_quorum=False
        self.assertEqual(self.consume(),'BLOCK_REPLAY')
    def test_concurrent_single_consumer(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            values=list(pool.map(lambda _:self.consume(),range(8)))
        self.assertEqual(values.count(m71.ACCEPTED),1)
        self.assertEqual(values.count('BLOCK_REPLAY'),7)
    def test_unauthorized_gates(self):self.assertEqual(s.failure_gates()['bad_credentials'],'BLOCK_UNAUTHORIZED')
    def test_untrusted_cert_gate(self):self.assertEqual(s.failure_gates()['untrusted_certificate'],'BLOCK_TLS')
    def test_commit_gate(self):self.assertEqual(s.failure_gates()['drop_after_commit'],'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_decision_blocked(self):
        data=s.decision();self.assertEqual(data['production'],'BLOCKED');self.assertFalse(data['real_fencing_executed']);self.assertEqual(data['ha'],'NOT_PROVEN')
    def test_decision_runtime_not_assumed(self):self.assertFalse(s.decision()['real_secure_etcd_executed'])
    def test_decision_runtime_limited(self):
        data=s.decision(runtime_executed=True)
        self.assertFalse(data['independent_hosts']);self.assertFalse(data['real_response_packet_loss_executed'])
    def test_no_fencing_in_compose(self):
        text=(ROOT/'milestones/phase72'/'compose.yml').read_text()
        self.assertNotIn('patroni:',text)
        self.assertNotIn('fencing:',text)
    def test_no_legacy_plaintext_warehouse(self):self.assertIn('https://etcd1:2379',(ROOT/'milestones/phase72'/'compose.yml').read_text())
    def test_runner_utf8(self):
        text=(ROOT/'scripts'/'run-phase72-security.py').read_text()
        self.assertIn("encoding='utf-8'",text);self.assertIn("errors='replace'",text)
    def test_runner_cleanup(self):
        text=(ROOT/'scripts'/'run-phase72-security.py').read_text()
        self.assertIn("'down','--volumes','--remove-orphans'",text)
        self.assertIn('shutil.rmtree(labdir',text)
    def test_runner_requires_acks(self):
        text=(ROOT/'scripts'/'run-phase72-security.py').read_text()
        self.assertIn('all_disposable_lab_acknowledgements_required',text)
    def test_old_phases_preserved(self):
        for phase in (69,70,71):self.assertTrue((ROOT/f'milestones/phase{phase}').is_dir())
    def test_no_production_claim(self):
        r=s.decision();self.assertFalse(r['production_ready']);self.assertFalse(r['real_promotion_authorized'])
    def test_proxy_disabled_for_internal_etcd(self):
        from unittest.mock import patch
        d=self.certdir
        class Fake:
            def __init__(self,*args,**kwargs):self.handlers=args
        with patch.object(s.urllib.request,'build_opener',side_effect=lambda *a: Fake(*a)) as opener, patch.object(s.AuthenticatedGateway,'_authenticate'):
            gate=s.AuthenticatedGateway('https://etcd1:2379',d/'ca.crt',d/'probe.crt',d/'probe.key','phase72-writer','secret')
        self.assertTrue(any(isinstance(h,s.urllib.request.ProxyHandler) and not h.proxies for h in gate.opener.handlers))

    def test_http_403_distinguished_without_body(self):
        from unittest.mock import patch
        import io
        d=self.certdir
        with patch.object(s.AuthenticatedGateway,'_authenticate'):
            gate=s.AuthenticatedGateway('https://etcd1:2379',d/'ca.crt',d/'probe.crt',d/'probe.key','phase72-writer','secret')
        forbidden=s.urllib.error.HTTPError('https://etcd1:2379/v3/kv/range',403,'contains-secret',{},io.BytesIO(b'private'))
        with patch.object(gate.opener,'open',side_effect=forbidden):
            with self.assertRaisesRegex(s.SecureUnavailable,'secure_http_status_403') as ctx:
                gate._post('/v3/kv/range',{'key':'AA=='})
        self.assertNotIn('private',str(ctx.exception))

    def test_retry_transient_auth_failure(self):
        from unittest.mock import patch
        d=self.certdir
        with patch.object(s.AuthenticatedGateway,'_authenticate'):
            gate=s.AuthenticatedGateway('https://etcd1:2379',d/'ca.crt',d/'probe.crt',d/'probe.key','phase72-writer','secret')
        with patch.object(gate,'_post',side_effect=[s.SecureUnavailable('secure_connection_unavailable'),{'token':'safe-token'}]) as post,patch('time.sleep'):
            gate._authenticate('phase72-writer','secret')
        self.assertEqual(post.call_count,2)
        self.assertEqual(gate.token,'safe-token')

    def test_auth_denied_never_retried(self):
        from unittest.mock import patch
        d=self.certdir
        with patch.object(s.AuthenticatedGateway,'_authenticate'):
            gate=s.AuthenticatedGateway('https://etcd1:2379',d/'ca.crt',d/'probe.crt',d/'probe.key','phase72-writer','secret')
        with patch.object(gate,'_post',side_effect=s.SecureUnavailable('secure_http_status_403')) as post,patch('time.sleep') as sleep:
            with self.assertRaisesRegex(s.SecureUnavailable,'secure_http_status_403'):
                gate._authenticate('phase72-writer','secret')
        self.assertEqual(post.call_count,1)
        sleep.assert_not_called()

    def test_phase72_cli_offline(self):
        import subprocess,sys
        x=subprocess.run([sys.executable,str(ROOT/'scripts'/'run-phase72-security.py'),'validate'],capture_output=True,text=True,timeout=15)
        self.assertEqual(x.returncode,0,x.stderr);self.assertIn('OFFLINE_PASS_RUNTIME_NOT_EXECUTED',x.stdout)
    def test_malformed_payload_never_accept(self):
        self.assertEqual(self.consume(),'VERIFIED_AND_CONSUMED_ETCD_LAB_ONLY')
        self.assertNotEqual(self.consume(),m71.ACCEPTED)

if __name__=='__main__':unittest.main()

class Phase72GatewayInternalMTLSTests(unittest.TestCase):
    """Regression: embedded etcd gRPC gateway uses its server leaf as client."""
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.certdir=Path(cls.tmp.name)
        c.generate(cls.certdir)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def test_server_leaf_has_both_eku_usages(self):
        from cryptography import x509
        from cryptography.x509.oid import ExtendedKeyUsageOID
        leaf=x509.load_pem_x509_certificate((self.certdir/'server.crt').read_bytes())
        eku=leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH,eku)
        self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH,eku)
    def test_gateway_internal_reverse_mtls_with_server_leaf(self):
        import ssl
        d=self.certdir
        srv=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.load_cert_chain(str(d/'server.crt'),str(d/'server.key'))
        srv.load_verify_locations(cafile=str(d/'ca.crt'))
        srv.verify_mode=ssl.CERT_REQUIRED
        srv.verify_flags |= ssl.VERIFY_X509_STRICT
        cli=ssl.create_default_context(cafile=str(d/'ca.crt'))
        cli.load_cert_chain(str(d/'server.crt'),str(d/'server.key'))
        cli.verify_flags |= ssl.VERIFY_X509_STRICT
        from_client, to_client=ssl.MemoryBIO(),ssl.MemoryBIO()
        from_server, to_server=ssl.MemoryBIO(),ssl.MemoryBIO()
        c_conn=cli.wrap_bio(from_client,to_client,server_hostname='etcd1')
        s_conn=srv.wrap_bio(from_server,to_server,server_side=True)
        client_ok=server_ok=False
        for _ in range(30):
            if not client_ok:
                try:c_conn.do_handshake();client_ok=True
                except ssl.SSLWantReadError:pass
            if not server_ok:
                try:s_conn.do_handshake();server_ok=True
                except ssl.SSLWantReadError:pass
            b=to_client.read()
            if b:from_server.write(b)
            b=to_server.read()
            if b:from_client.write(b)
            if client_ok and server_ok:break
        self.assertTrue(client_ok and server_ok)
        self.assertIsNotNone(s_conn.getpeercert())

class Phase72QuorumAuthFixTests(unittest.TestCase):
    """Prevent false failures and false proofs when auth is unavailable after quorum loss."""
    @classmethod
    def setUpClass(cls):
        path=ROOT/'scripts'/'phase72-container-probe.py'
        spec=importlib.util.spec_from_file_location('phase72_probe_fix5',path)
        cls.probe=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.probe)

    def test_unavailable_auth_blocks_without_claiming_kv_probe(self):
        def fail():raise s.SecureUnavailable('secure_connection_unavailable')
        out=self.probe.during_quorum_gate(fail)
        self.assertEqual(out['auth_during_quorum_loss'],'BLOCK_UNAVAILABLE_OR_UNKNOWN')
        self.assertFalse(out['kv_read_attempted'])
        self.assertFalse(out['kv_write_attempted'])

    def test_503_auth_blocks_without_claiming_kv_probe(self):
        def fail():raise s.SecureUnavailable('secure_http_status_503')
        out=self.probe.during_quorum_gate(fail)
        self.assertEqual(out['missing_quorum_read'],'NOT_ATTEMPTED_AUTH_UNAVAILABLE')

    def test_authentication_denial_does_not_pass_as_quorum_loss(self):
        for status in ('secure_http_status_401','secure_http_status_403','secure_tls_verification_failed'):
            with self.subTest(status=status):
                def fail():raise s.SecureUnavailable(status)
                with self.assertRaises(s.SecureUnavailable):
                    self.probe.during_quorum_gate(fail)

    def test_available_gateway_uses_real_read_and_write_gate(self):
        from unittest.mock import patch
        class StubRegistry:
            def __init__(self, gateway):pass
            def reconcile(self,e):return 'BLOCK_UNAVAILABLE_OR_UNKNOWN'
            def consume(self,e,x,t,n):return 'BLOCK_UNAVAILABLE_OR_UNKNOWN'
        with patch.object(self.probe.m71,'ConsensusReplayRegistry',StubRegistry),patch.object(self.probe,'envelope',return_value=({}, {}, {})):
            out=self.probe.during_quorum_gate(lambda:object())
        self.assertTrue(out['kv_read_attempted'])
        self.assertTrue(out['kv_write_attempted'])
