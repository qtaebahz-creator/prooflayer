"""Phase 78: strictly authenticated, read-only TCP mTLS readiness probes.

No PostgreSQL, etcd, HTTP, fencing, promotion or production functionality.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import ipaddress
import json
import secrets
import socket
import ssl
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_topology(obj):
    if not isinstance(obj, dict) or set(obj) != {'schema', 'members', 'fencing', 'promotion', 'production'}:
        raise ValueError('invalid_topology_shape')
    if obj['schema'] != 'phase78-three-member-preparation-v1' or any(obj[k] != 'DISABLED' for k in ('fencing', 'promotion')) or obj['production'] != 'BLOCKED':
        raise ValueError('unsafe_topology_policy')
    nodes = obj['members']
    if not isinstance(nodes, list) or len(nodes) != 3:
        raise ValueError('exactly_three_members_required')
    ids, domains, addresses, peer_sans = set(), set(), set(), set()
    for node in nodes:
        if not isinstance(node, dict) or set(node) != {'id', 'advertise_ip', 'fault_domain', 'peer_dns_san', 'client_port', 'peer_port', 'voting'}:
            raise ValueError('invalid_member')
        if node['voting'] is not True or not all(isinstance(node[x], str) and len(node[x]) > 2 for x in ('id','fault_domain','peer_dns_san')):
            raise ValueError('invalid_voting_or_identity')
        ip = ipaddress.ip_address(node['advertise_ip'])
        if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError('not_a_private_distinct_host')
        if not all(type(node[p]) is int and 1024 <= node[p] <= 65535 for p in ('client_port','peer_port')) or node['client_port'] == node['peer_port']:
            raise ValueError('invalid_ports')
        ids.add(node['id']); domains.add(node['fault_domain']); addresses.add(str(ip));peer_sans.add(node['peer_dns_san'])
    if not all(len(x) == 3 for x in (ids,domains,addresses,peer_sans)):
        raise ValueError('duplicate_member_or_fault_domain')
    return {'members':3,'voting_members':3,'majority':2,'topology_preflight':'PASS',
            'real_cross_host_quorum_executed':False,'fault_domain_independence_attested':False}


def server_context(ca, cert, key):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(certfile=str(cert),keyfile=str(key))
    return ctx


def client_context(ca, cert, key):
    ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile=str(ca))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.check_hostname=True
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=str(cert),keyfile=str(key))
    return ctx


def _receive(conn, maxlen=4096):
    data=b''
    while not data.endswith(b'\n'):
        piece=conn.recv(512)
        if not piece:raise ConnectionError('unexpected_eof')
        data+=piece
        if len(data)>maxlen:raise ValueError('message_too_large')
    return json.loads(data.decode('utf-8'))


def _send(conn,obj):
    conn.sendall(json.dumps(obj,sort_keys=True,separators=(',',':')).encode()+b'\n')


def receive_once(listener, *, context, expected_client_sha256, deployment, timeout=8):
    listener.settimeout(timeout)
    raw,_=listener.accept()
    with raw:
        raw.settimeout(timeout)
        with context.wrap_socket(raw,server_side=True) as conn:
            client_der=conn.getpeercert(binary_form=True)
            if not client_der or sha256(client_der)!=expected_client_sha256:
                raise ValueError('untrusted_client_certificate_pin')
            req=_receive(conn)
            if not isinstance(req,dict) or set(req) != {'deployment','nonce','action'} or req['deployment'] != deployment or req['action'] != 'readiness' or not isinstance(req['nonce'],str) or len(req['nonce'])!=64 or any(c not in '0123456789abcdef' for c in req['nonce']):
                raise ValueError('invalid_readiness_request')
            reply={'deployment':deployment,'nonce':req['nonce'],'status':'READ_ONLY_MTLS_HANDSHAKE','production':'BLOCKED','fencing':'NOT_EXECUTED'}
            _send(conn,reply)
            return {'server_received_readiness':True,'mutual_tls_client_pin_verified':True,'no_application_mutation':True}


def probe(*,address,port,dns_name,ca,cert,key,expected_server_sha256,deployment,timeout=8):
    nonce=secrets.token_hex(32)
    ctx=client_context(ca,cert,key)
    with socket.create_connection((address,port),timeout=timeout) as raw:
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw,server_hostname=dns_name) as conn:
            der=conn.getpeercert(binary_form=True)
            if not der or sha256(der)!=expected_server_sha256:
                raise ValueError('untrusted_server_certificate_pin')
            _send(conn,{'deployment':deployment,'nonce':nonce,'action':'readiness'})
            reply=_receive(conn)
            if reply!={'deployment':deployment,'nonce':nonce,'status':'READ_ONLY_MTLS_HANDSHAKE','production':'BLOCKED','fencing':'NOT_EXECUTED'}:
                raise ValueError('readiness_response_mismatch')
            return {'on_wire_mutual_tls':True,'server_certificate_pinned':True,'fresh_nonce_echoed':True,
                    'read_only':True,'etcd_quorum_proven':False,'independent_hosts_proven':False,
                    'production':'BLOCKED'}


def pem_cert_sha256(path):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert=x509.load_pem_x509_certificate(Path(path).read_bytes())
    return sha256(cert.public_bytes(serialization.Encoding.DER))
