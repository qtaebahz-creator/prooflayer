"""Phase72: TLS/RBAC preflight and safe etcd response-loss wrapper. LAB ONLY.

No independent fencing, no promotion. Errors fail closed.
"""
from __future__ import annotations
import base64
import datetime as dt
import json
from pathlib import Path
import re
import ssl
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

PREFIX='/prooflayer/phase71/disposable/v1/'
ALLOWED=('https://etcd1:2379','https://etcd2:2379','https://etcd3:2379')
PATHS=('/v3/kv/txn','/v3/kv/range')

from milestones.phase71.consensus_registry import Unavailable
class SecureUnavailable(Unavailable):pass


def verify_certificate_bundle(ca_pem:bytes, server_pem:bytes, client_pem:bytes,client_key_pem:bytes, *,now=None):
    """Static identity/scope/preflight. Not a TLS handshake or complete chain verifier."""
    now=now or dt.datetime.now(dt.timezone.utc)
    ca=x509.load_pem_x509_certificate(ca_pem)
    server=x509.load_pem_x509_certificate(server_pem)
    client=x509.load_pem_x509_certificate(client_pem)
    key=serialization.load_pem_private_key(client_key_pem,password=None)
    if ca.subject!=ca.issuer:raise ValueError('ca_not_self_issued')
    basic=ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not basic.ca:raise ValueError('not_ca')
    # Strict OpenSSL verification (Python 3.13+) requires SKI on the CA and
    # a matching AKI on each issued certificate. Do not weaken TLS flags.
    ca_ski=ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    # HTTP gRPC-Gateway rejects CN-based client identity. A non-empty CN
    # on the gateway's server certificate can also break its internal proxy.
    # Keep mTLS and use explicit RBAC token authorization, never disable TLS.
    for leaf in (server,client):
        if leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            raise ValueError('gateway_certificate_common_name_forbidden')
    for leaf in (server,client):
        leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        aki=leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        if aki.key_identifier!=ca_ski:raise ValueError('authority_key_identifier_mismatch')
    for c in (ca,server,client):
        if not c.not_valid_before_utc<=now<=c.not_valid_after_utc:raise ValueError('certificate_outside_validity')
    if client.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError('client_key_mismatch')
    san=server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    for host in ('etcd1','etcd2','etcd3'):
        if host not in san.get_values_for_type(x509.DNSName):raise ValueError('missing_server_san')
    server_eku=server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    client_eku=client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.SERVER_AUTH not in server_eku:raise ValueError('missing_server_usage')
    if ExtendedKeyUsageOID.CLIENT_AUTH not in server_eku:raise ValueError('missing_gateway_internal_client_usage')
    if ExtendedKeyUsageOID.CLIENT_AUTH not in client_eku:raise ValueError('missing_client_usage')
    return 'STATIC_TLS_POLICY_PASS_NOT_HANDSHAKE'


def check_compose_policy(text):
    """Conservative policy check on lab compose source; not a runtime attestation."""
    needed=('https://', '--client-cert-auth=true','--trusted-ca-file=',
       '--cert-file=','--key-file=','--peer-client-cert-auth=true',
       '--peer-trusted-ca-file=','internal: true','no-new-privileges:true')
    if any(token not in text for token in needed):raise ValueError('missing_tls_or_isolation_policy')
    if re.search(r'^\s+ports:',text,re.M):raise ValueError('host_port_exposure')
    if 'prooflayer-phase58-client:lab-v1' not in text:raise ValueError('unverified_client_image')
    return 'COMPOSE_TLS_POLICY_PASS_NOT_RUNTIME_PROOF'


class AuthenticatedGateway:
    """Restricted TLS etcd gateway. No ambient HTTP proxies or credentials in errors."""
    def __init__(self,endpoint,ca_file,client_cert,client_key,username,password,timeout=3):
        if endpoint not in ALLOWED:raise ValueError('endpoint_not_private_lab_tls')
        if not isinstance(username,str) or username!='phase72-writer':raise ValueError('not_scoped_lab_user')
        if not isinstance(password,str) or not password:raise ValueError('no_password')
        self.endpoint=endpoint;self.timeout=timeout
        self.ctx=ssl.create_default_context(cafile=str(ca_file))
        self.ctx.load_cert_chain(certfile=str(client_cert),keyfile=str(client_key))
        self.ctx.check_hostname=True;self.ctx.verify_mode=ssl.CERT_REQUIRED
        # Docker's internal etcd FQDN must never use an inherited proxy.
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),
                         urllib.request.HTTPSHandler(context=self.ctx))
        self.token=None
        self._authenticate(username,password)

    def _post(self,path,body,token=None):
        if path not in PATHS+('/v3/auth/authenticate',):raise ValueError('forbidden_endpoint')
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']=token
        req=urllib.request.Request(self.endpoint+path,
                    data=json.dumps(body,sort_keys=True,separators=(',',':')).encode(),headers=headers,method='POST')
        try:
            with self.opener.open(req,timeout=self.timeout) as resp:
                if resp.status!=200:raise SecureUnavailable('secure_http_non200')
                obj=json.loads(resp.read(1048576))
                if not isinstance(obj,dict):raise SecureUnavailable('secure_malformed_body')
                return obj
        except urllib.error.HTTPError as exc:
            # Never include response bodies: they may contain security metadata.
            raise SecureUnavailable('secure_http_status_'+str(exc.code)) from None
        except ssl.SSLCertVerificationError:
            raise SecureUnavailable('secure_tls_verification_failed') from None
        except ssl.SSLError:
            raise SecureUnavailable('secure_tls_handshake_failed') from None
        except (urllib.error.URLError,TimeoutError,ConnectionError,OSError) as exc:
            reason=getattr(exc,'reason',None)
            if isinstance(reason,ssl.SSLCertVerificationError):
                code='secure_tls_verification_failed'
            elif isinstance(reason,ssl.SSLError):
                code='secure_tls_handshake_failed'
            elif isinstance(reason,(TimeoutError,)):
                code='secure_connection_timeout'
            else:
                code='secure_connection_unavailable'
            raise SecureUnavailable(code) from None
        except (ValueError,UnicodeDecodeError):
            raise SecureUnavailable('secure_response_malformed') from None

    def _authenticate(self,user,password):
        # Startup after auth enable may race with etcd membership and leader refresh.
        # Retry only transport/temporary server failures; never retry denied users.
        import time
        for attempt in range(20):
            try:
                response=self._post('/v3/auth/authenticate',{'name':user,'password':password})
                token=response.get('token')
                if not isinstance(token,str) or not token:raise SecureUnavailable('authentication_token_missing')
                self.token=token
                return
            except SecureUnavailable as exc:
                if str(exc) in ('secure_http_status_400','secure_http_status_401',
                                'secure_http_status_403','secure_tls_verification_failed',
                                'secure_tls_handshake_failed','authentication_token_missing'):
                    raise
                if attempt==19:raise
                time.sleep(0.4)

    def call(self,path,body):
        if path not in PATHS:raise ValueError('forbidden_endpoint')
        return self._post(path,body,self.token)

class DropFirstConfirmedResponse:
    """Fault-injection hook: a real etcd commit happens, then client loses reply.

    The local wrapper can drop a response ONLY after the transport's txn call
    returns success (and therefore is not a real network packet loss test).
    """
    def __init__(self,transport):self.transport=transport;self.injected=False
    def call(self,path,body):
        result=self.transport.call(path,body)
        if path=='/v3/kv/txn' and result.get('succeeded') is True and not self.injected:
            self.injected=True
            raise SecureUnavailable('simulated_response_drop_after_real_etcd_commit')
        return result


def failure_gates():
    return {'bad_credentials':'BLOCK_UNAUTHORIZED',
       'untrusted_certificate':'BLOCK_TLS',
       'missing_certificate':'BLOCK_TLS',
       'missing_quorum':'BLOCK_UNAVAILABLE_OR_UNKNOWN',
       'expired_evidence':'BLOCK_FRESHNESS',
       'drop_after_commit':'BLOCK_UNAVAILABLE_OR_UNKNOWN',
       'reconcile_after_commit':'CONSUMED_OBSERVED_NO_AUTHORIZATION'}


def decision(*,runtime_executed=False,details=None):
    details=details or {}
    return {'phase':72,'scope':'disposable-single-docker-host-authenticated-etcd-lab-only',
      'offline_policy':'PASS','secure_docker_lab':'PASS' if runtime_executed else 'NOT_EXECUTED',
      'real_secure_etcd_executed':bool(runtime_executed),
      'real_response_packet_loss_executed':False,
      'response_loss_after_real_commit_injected':bool(runtime_executed),
      'independent_hosts':False,'real_fencing_executed':False,
      'real_promotion_authorized':False,'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN',
      'production':'BLOCKED','production_ready':False, 'security_gates':failure_gates(),**details}
