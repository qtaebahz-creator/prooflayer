"""Read-only mTLS connection challenge and separately pinned Ed25519 receipts.

No host independence is proven by this protocol alone. All pins are operator
supplied; verification cannot attest to how they were acquired.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import re
import secrets
import socket
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from milestones.phase78 import network as tls

HEX64=re.compile(r'^[0-9a-f]{64}$')
LABEL=re.compile(r'^[a-z][a-z0-9-]{2,62}$')
SAFETY={'production':'BLOCKED','ha':'NOT_PROVEN','fencing':'NOT_EXECUTED','promotion_authorized':False}

def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def digest(x):return hashlib.sha256(x).hexdigest()
def stamp():return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
def check_hex(x):
    if not isinstance(x,str) or not HEX64.fullmatch(x):raise ValueError('invalid_hex64')
def check_label(x):
    if not isinstance(x,str) or not LABEL.fullmatch(x):raise ValueError('invalid_identifier')
def load_private(path):
    k=serialization.load_pem_private_key(Path(path).read_bytes(),password=None)
    if not isinstance(k,Ed25519PrivateKey):raise ValueError('ed25519_key_required')
    return k

def public_hex(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
def fingerprint(k):return digest(bytes.fromhex(public_hex(k)))
def sign(k,body):return {'body':body,'pub':public_hex(k),'sig':k.sign(canonical(body)).hex()}
def verify(envelope,expected_pin):
    check_hex(expected_pin)
    if not isinstance(envelope,dict) or set(envelope)!={'body','pub','sig'}:raise ValueError('bad_envelope')
    try:pub=bytes.fromhex(envelope['pub']);sig=bytes.fromhex(envelope['sig'])
    except (TypeError,ValueError) as ex:raise ValueError('bad_signature_encoding') from ex
    if len(pub)!=32 or len(sig)!=64 or digest(pub)!=expected_pin:raise ValueError('signer_pin_mismatch')
    try:Ed25519PublicKey.from_public_bytes(pub).verify(sig,canonical(envelope['body']))
    except (InvalidSignature,ValueError,TypeError) as ex:raise ValueError('invalid_receipt_signature') from ex
    return envelope['body']

def check_age(iso,maximum_age_seconds=120):
    if not isinstance(iso,str) or not iso.endswith('Z'):raise ValueError('invalid_utc_timestamp')
    try:t=dt.datetime.fromisoformat(iso[:-1]+'+00:00')
    except ValueError as ex:raise ValueError('invalid_utc_timestamp') from ex
    age=(dt.datetime.now(dt.timezone.utc)-t).total_seconds()
    if age < -30 or age > maximum_age_seconds:raise ValueError('stale_or_future_request')

def check_request(body,*,deployment,client_host,server_host,challenge,client_cert_pin):
    if not isinstance(body,dict) or set(body)!={'protocol','deployment','client_host','server_host','challenge','nonce','time','client_cert_pin','mode'}:raise ValueError('invalid_request_fields')
    if body['protocol']!='phase79-mtls-readiness-v1' or body['mode']!='READ_ONLY':raise ValueError('invalid_request_protocol')
    if (body['deployment'],body['client_host'],body['server_host'],body['challenge'],body['client_cert_pin'])!=(deployment,client_host,server_host,challenge,client_cert_pin):raise ValueError('request_identity_mismatch')
    check_hex(body['nonce']);check_hex(body['challenge']);check_hex(body['client_cert_pin']);check_age(body['time'])

def check_reply(body,req,*,server_cert_pin):
    if not isinstance(body,dict) or set(body)!={'protocol','request_digest','nonce','challenge','server_host','client_host','server_cert_pin','result','safety','time'}:raise ValueError('invalid_reply_fields')
    if body['protocol']!='phase79-mtls-readiness-v1' or body['result']!='READ_ONLY_MUTUAL_AUTH' or body['safety']!=SAFETY:raise ValueError('unsafe_reply')
    if body['request_digest']!=digest(canonical(req)) or body['nonce']!=req['nonce'] or body['challenge']!=req['challenge'] or body['server_host']!=req['server_host'] or body['client_host']!=req['client_host'] or body['server_cert_pin']!=server_cert_pin:raise ValueError('reply_not_bound_to_request')
    check_age(body['time'])

def check_params(deployment,client_host,server_host,challenge,client_cert_pin,server_cert_pin):
    for val in (deployment,client_host,server_host):check_label(val)
    if client_host==server_host:raise ValueError('host_ids_must_differ')
    for val in (challenge,client_cert_pin,server_cert_pin):check_hex(val)

def receive_once(listener,*,context,server_signing_key,client_signer_pin,client_cert_pin,server_cert_pin,deployment,client_host,server_host,challenge,timeout=8):
    check_params(deployment,client_host,server_host,challenge,client_cert_pin,server_cert_pin)
    listener.settimeout(timeout)
    raw,_=listener.accept()
    with raw:
      raw.settimeout(timeout)
      with context.wrap_socket(raw,server_side=True) as conn:
        peer=conn.getpeercert(binary_form=True)
        if not peer or digest(peer)!=client_cert_pin:raise ValueError('tls_client_certificate_pin_mismatch')
        request_env=tls._receive(conn)
        req=verify(request_env,client_signer_pin)
        check_request(req,deployment=deployment,client_host=client_host,server_host=server_host,challenge=challenge,client_cert_pin=client_cert_pin)
        reply={'protocol':'phase79-mtls-readiness-v1','request_digest':digest(canonical(req)),'nonce':req['nonce'],'challenge':challenge,'server_host':server_host,'client_host':client_host,'server_cert_pin':server_cert_pin,'result':'READ_ONLY_MUTUAL_AUTH','safety':SAFETY.copy(),'time':stamp()}
        receipt=sign(server_signing_key,reply)
        tls._send(conn,receipt)
        return {'side':'server','status':'PASS','request':request_env,'reply':receipt,'client_tls_cert_verified':True,'client_signer_verified':True,'mutual_tls_on_wire':True,**SAFETY}

def probe(*,address,port,dns_name,ca,cert,key,client_signing_key,server_signer_pin,client_cert_pin,server_cert_pin,deployment,client_host,server_host,challenge,timeout=8):
    check_params(deployment,client_host,server_host,challenge,client_cert_pin,server_cert_pin)
    if not (1<=int(port)<=65535):raise ValueError('bad_port')
    if tls.pem_cert_sha256(cert)!=client_cert_pin:raise ValueError('local_client_certificate_pin_mismatch')
    req={'protocol':'phase79-mtls-readiness-v1','deployment':deployment,'client_host':client_host,'server_host':server_host,'challenge':challenge,'nonce':secrets.token_hex(32),'time':stamp(),'client_cert_pin':client_cert_pin,'mode':'READ_ONLY'}
    request_env=sign(client_signing_key,req)
    ctx=tls.client_context(ca,cert,key)
    with socket.create_connection((address,port),timeout=timeout) as raw:
      raw.settimeout(timeout)
      with ctx.wrap_socket(raw,server_hostname=dns_name) as conn:
        der=conn.getpeercert(binary_form=True)
        if not der or digest(der)!=server_cert_pin:raise ValueError('tls_server_certificate_pin_mismatch')
        tls._send(conn,request_env)
        receipt=tls._receive(conn)
        body=verify(receipt,server_signer_pin)
        check_reply(body,req,server_cert_pin=server_cert_pin)
        return {'side':'client','status':'PASS','request':request_env,'reply':receipt,'server_tls_cert_verified':True,'server_signer_verified':True,'mutual_tls_on_wire':True,**SAFETY}

def verify_pair(server,client,*,server_signer_pin,client_signer_pin,challenge,client_cert_pin,server_cert_pin,deployment):
    for obj,side in ((server,'server'),(client,'client')):
      if not isinstance(obj,dict) or obj.get('side')!=side or obj.get('status')!='PASS':raise ValueError('missing_side_report')
      if obj.get('promotion_authorized') is not False or obj.get('production')!='BLOCKED':raise ValueError('unsafe_side_report')
    if server.get('request')!=client.get('request') or server.get('reply')!=client.get('reply'):raise ValueError('receipts_disagree')
    req=verify(client['request'],client_signer_pin)
    check_request(req,deployment=deployment,client_host=req.get('client_host'),server_host=req.get('server_host'),challenge=challenge,client_cert_pin=client_cert_pin)
    if req['client_host']==req['server_host']:raise ValueError('duplicate_hosts')
    reply=verify(server['reply'],server_signer_pin)
    check_reply(reply,req,server_cert_pin=server_cert_pin)
    if not (server.get('client_tls_cert_verified') is True and client.get('server_tls_cert_verified') is True and server.get('mutual_tls_on_wire') is True and client.get('mutual_tls_on_wire') is True):raise ValueError('transport_evidence_incomplete')
    return {'status':'SIGNED_NETWORK_RECEIPTS_MATCH','network_exchange_reported':True,'signed_transcript_verified':True,'operator_provided_pins_matched':True,'operator_pin_provenance_verified':False,'independent_physical_hosts_proven':False,'independent_fault_domains_proven':False,'real_etcd_three_host_quorum_executed':False,**SAFETY}
