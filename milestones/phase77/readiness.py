"""Two-host signed readiness evidence. NOT distributed HA or on-wire mTLS proof.

Local Ed25519 signatures bind a host claim to an operator challenge. The verifier
requires out-of-band pinned public-key fingerprints. No IP connectivity/fencing.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.x509.oid import ExtensionOID,ExtendedKeyUsageOID

NAME=re.compile(r"^[a-z][a-z0-9-]{2,62}$")
HEX64=re.compile(r"^[0-9a-f]{64}$")
KEYS={'deployment_id','host_id','role','challenge','issued_at','expires_at','tls_cert_sha256','tls_ca_sha256','tls_dns_san','safety'}
PROHIBITED={'HA_PROVEN','PRODUCTION_READY'}

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def digest(blob):return hashlib.sha256(blob).hexdigest()
def utc_now():return dt.datetime.now(dt.timezone.utc)
def timestamp(x):
    if not isinstance(x,str) or not x.endswith('Z'):raise ValueError('timestamp_requires_UTC_Z')
    return dt.datetime.fromisoformat(x[:-1]+'+00:00')
def stamp(x):return x.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z')
def check_name(x):
    if not isinstance(x,str) or not NAME.fullmatch(x):raise ValueError('invalid_host_or_deployment_label')
def check_challenge(c):
    if not isinstance(c,str) or not HEX64.fullmatch(c):raise ValueError('invalid_operator_challenge')
def check_cert(cert_pem,ca_pem,expected_dns,now=None):
    """Verify lab leaf CA signature, expiration, exact pinned SAN, and serverAuth.

    This is an OFFLINE certificate preflight, not proof of TLS transport.
    """
    check_name(expected_dns)
    leaf=x509.load_pem_x509_certificate(cert_pem)
    ca=x509.load_pem_x509_certificate(ca_pem)
    now=now or utc_now()
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('not_ca')
    ca_nb=getattr(ca,'not_valid_before_utc',ca.not_valid_before.replace(tzinfo=dt.timezone.utc))
    ca_na=getattr(ca,'not_valid_after_utc',ca.not_valid_after.replace(tzinfo=dt.timezone.utc))
    if not ca_nb<=now<ca_na:raise ValueError('ca_expired_or_future')
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:raise ValueError('leaf_must_not_be_ca')
    if leaf.issuer!=ca.subject:raise ValueError('issuer_mismatch')
    pk=ca.public_key()
    try:
        if isinstance(pk,ec.EllipticCurvePublicKey):pk.verify(leaf.signature,leaf.tbs_certificate_bytes,ec.ECDSA(leaf.signature_hash_algorithm))
        elif isinstance(pk,rsa.RSAPublicKey):pk.verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
        else:raise ValueError('unsupported_certificate_signature')
    except (InvalidSignature,ValueError) as exc:raise ValueError('certificate_signature_invalid') from exc
    nb=getattr(leaf,'not_valid_before_utc',leaf.not_valid_before.replace(tzinfo=dt.timezone.utc))
    na=getattr(leaf,'not_valid_after_utc',leaf.not_valid_after.replace(tzinfo=dt.timezone.utc))
    if not nb<=now<na:raise ValueError('certificate_expired_or_future')
    sans=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    if expected_dns not in sans:raise ValueError('certificate_san_mismatch')
    eku=leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if ExtendedKeyUsageOID.SERVER_AUTH not in eku:raise ValueError('server_auth_required')
    return {'tls_cert_sha256':digest(leaf.public_bytes(serialization.Encoding.DER)),
            'tls_ca_sha256':digest(ca.public_bytes(serialization.Encoding.DER)),
            'tls_dns_san':expected_dns}

def claim(key,*,deployment_id,host_id,role,challenge,tls,now=None):
    check_name(deployment_id);check_name(host_id);check_challenge(challenge)
    if role not in ('host-a','host-b'):raise ValueError('invalid_role')
    if not isinstance(tls,dict) or set(tls)!={'tls_cert_sha256','tls_ca_sha256','tls_dns_san'}:raise ValueError('invalid_tls_evidence')
    if any(not HEX64.fullmatch(tls[k]) for k in ('tls_cert_sha256','tls_ca_sha256')):raise ValueError('invalid_tls_hash')
    if tls['tls_dns_san']!=host_id:raise ValueError('tls_hostname_mismatch')
    now=now or utc_now()
    body={'deployment_id':deployment_id,'host_id':host_id,'role':role,'challenge':challenge,
          'issued_at':stamp(now),'expires_at':stamp(now+dt.timedelta(minutes=15)),
          **tls,'safety':'READINESS_ONLY_NO_PRODUCTION_OR_FENCING'}
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return {'claim':body,'public_key_hex':pub.hex(),'signature_hex':key.sign(canonical(body)).hex()}

def verify_one(ev,*,expected_fingerprint,now=None):
    if not isinstance(ev,dict) or set(ev)!={'claim','public_key_hex','signature_hex'}:raise ValueError('evidence_shape_invalid')
    if not isinstance(expected_fingerprint,str) or not HEX64.fullmatch(expected_fingerprint):raise ValueError('pin_missing_or_invalid')
    try:pub=bytes.fromhex(ev['public_key_hex']);sig=bytes.fromhex(ev['signature_hex'])
    except (ValueError,TypeError):raise ValueError('evidence_encoding_invalid')
    if len(pub)!=32 or len(sig)!=64:raise ValueError('evidence_key_or_signature_length')
    if digest(pub)!=expected_fingerprint:raise ValueError('untrusted_host_fingerprint')
    body=ev['claim']
    if not isinstance(body,dict) or set(body)!=KEYS:raise ValueError('claim_fields_invalid')
    check_name(body['deployment_id']);check_name(body['host_id']);check_challenge(body['challenge'])
    if body['role'] not in ('host-a','host-b'):raise ValueError('role_invalid')
    if body['safety']!='READINESS_ONLY_NO_PRODUCTION_OR_FENCING':raise ValueError('unsafe_status_claim')
    if body['tls_dns_san']!=body['host_id']:raise ValueError('tls_host_claim_mismatch')
    for field in ('tls_cert_sha256','tls_ca_sha256'):
        if not isinstance(body[field],str) or not HEX64.fullmatch(body[field]):raise ValueError('bad_certificate_hash')
    now=now or utc_now();issued=timestamp(body['issued_at']);expires=timestamp(body['expires_at'])
    if issued>now+dt.timedelta(seconds=60) or expires<now or expires-issued>dt.timedelta(minutes=15) or expires<=issued:raise ValueError('stale_or_future_evidence')
    try:Ed25519PublicKey.from_public_bytes(pub).verify(sig,canonical(body))
    except InvalidSignature as exc:raise ValueError('invalid_signature') from exc
    return body

def verify_pair(a,b,*,pin_a,pin_b,challenge,deployment_id,now=None):
    check_name(deployment_id);check_challenge(challenge)
    ca=verify_one(a,expected_fingerprint=pin_a,now=now)
    cb=verify_one(b,expected_fingerprint=pin_b,now=now)
    if ca['role']!='host-a' or cb['role']!='host-b':raise ValueError('host_roles_invalid')
    if ca['host_id']==cb['host_id'] or a['public_key_hex']==b['public_key_hex']:raise ValueError('hosts_not_distinct')
    if ca['deployment_id']!=deployment_id or cb['deployment_id']!=deployment_id:raise ValueError('deployment_mismatch')
    if ca['challenge']!=challenge or cb['challenge']!=challenge:raise ValueError('challenge_mismatch')
    if ca['tls_ca_sha256']!=cb['tls_ca_sha256']:raise ValueError('different_trust_roots')
    if ca['tls_cert_sha256']==cb['tls_cert_sha256']:raise ValueError('shared_leaf_certificate')
    return {'status':'OFFLINE_PAIR_EVIDENCE_VERIFIED','deployment_id':deployment_id,
            'roles':['host-a','host-b'],'host_ids':[ca['host_id'],cb['host_id']],
            'signatures_valid':True,'supplied_public_key_pins_matched':True,'out_of_band_pin_provenance_verified':False,
            'certificate_preflight_claims_signed':True,
            'actual_network_mtls_tested':False,'independent_hosts_proven':False,
            'real_fencing_executed':False,'ha':'NOT_PROVEN','rpo':'NOT_PROVEN',
            'production':'BLOCKED'}

def safe_write(path,data):
    path=Path(path)
    if path.exists():raise ValueError('refuse_overwrite_existing_file')
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=__import__('os').open(path,__import__('os').O_WRONLY|__import__('os').O_CREAT|__import__('os').O_EXCL,0o600)
    with __import__('os').fdopen(fd,'wb') as f:f.write(data)
    return path

def enroll(directory,*,deployment_id,host_id,role,challenge,cert_path,ca_path):
    directory=Path(directory)
    if directory.exists():raise ValueError('refuse_overwrite_existing_directory')
    # Only DISPOSABLE signing keys, never reuse for application authentication.
    tls=check_cert(Path(cert_path).read_bytes(),Path(ca_path).read_bytes(),host_id)
    key=Ed25519PrivateKey.generate()
    directory.mkdir(parents=True,mode=0o700)
    private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    safe_write(directory/'DISPOSABLE-READINESS-ONLY.key',private)
    ev=claim(key,deployment_id=deployment_id,host_id=host_id,role=role,challenge=challenge,tls=tls)
    safe_write(directory/'evidence.json',(json.dumps(ev,indent=2)+'\n').encode())
    pub=bytes.fromhex(ev['public_key_hex'])
    safe_write(directory/'fingerprint.txt',(digest(pub)+'\n').encode())
    return ev,digest(pub)
