"""Phase 98: optional Ed25519 witness signature on a Phase97 custody receipt.

No Docker, no copying snapshot bytes, no uploads. Signature proves possession
of a private key, NOT physical host independence, hardware identity, encryption,
or independence of the witness. Fingerprint must be pinned out of band.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from milestones.phase97 import custody as C
from milestones.phase92 import restore as P

SCHEMA='prooflayer-phase98-witness-attestation-v1'
REPORT='prooflayer-phase98-witness-verification-v1'
HEX=re.compile(r'^[0-9a-f]{64}$')

def canonical(data):return json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
def sha(data):return hashlib.sha256(data).hexdigest()
def _file(path):return C._file(path)
def _out(path,media=None):return C._new(path,[media] if media else [])
def _write_bytes_new(target, raw, secret=False):
    target=pathlib.Path(target)
    fd=os.open(str(target),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600 if secret else 0o644)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
    except BaseException:
        try:target.unlink()
        except OSError:pass
        raise

def public_fingerprint(public_pem):
    key=serialization.load_pem_public_key(public_pem)
    if not isinstance(key,Ed25519PublicKey):raise ValueError('ed25519_public_key_required')
    return sha(key.public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw))

def keygen(private_path,public_path,password):
    if not isinstance(password,str) or len(password)<12:raise ValueError('key_password_too_short')
    priv=_out(private_path);pub=_out(public_path)
    if priv==pub:raise ValueError('private_public_same_path')
    key=Ed25519PrivateKey.generate()
    private_pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password.encode()))
    public_pem=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    _write_bytes_new(priv,private_pem,True)
    _write_bytes_new(pub,public_pem)
    return public_fingerprint(public_pem)

def _input(media,challenge,receipt):
    d,m,c=C.inspect(media,challenge)
    # Leverage phase97 audit to check receipt chain before signing it.
    C.audit(media,challenge,receipt)
    rp=_file(receipt);cp=_file(challenge)
    return d,m,c,rp,cp

def attest(media,challenge,receipt,private_key,password,output,witness_label,environment_observation):
    if not isinstance(witness_label,str) or not 3<=len(witness_label.strip())<=100:raise ValueError('witness_label_required')
    if not isinstance(environment_observation,str) or not 3<=len(environment_observation.strip())<=400:raise ValueError('environment_observation_required')
    d,m,c,rp,cp=_input(media,challenge,receipt)
    dest=_out(output,d)
    private_data=_file(private_key).read_bytes()
    key=serialization.load_pem_private_key(private_data,password=password.encode())
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_private_key_required')
    public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    body={'schema':SCHEMA,'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
          'witness_label_operator_supplied':witness_label.strip(),
          'environment_observation_operator_supplied':environment_observation.strip(),
          'challenge_sha256':P.digest(cp),'receipt_sha256':P.digest(rp),
          'challenge_nonce':c['challenge_nonce'],
          'media_manifest_sha256':P.digest(d/'phase96-media-manifest.json'),
          'snapshot_sha256':m['snapshot_sha256'],'snapshot_size':m['snapshot_size'],
          'public_key_fingerprint_sha256':public_fingerprint(public),
          'storage_independence':'NOT_PROVEN','encrypted_at_rest':'NOT_PROVEN',
          'host_identity_attested':'NOT_PROVEN','production':'BLOCKED'}
    signature=key.sign(canonical(body))
    obj={'signed_payload':body,'signature_ed25519_hex':signature.hex()}
    P._atomic_new(dest,obj)
    return obj

def verify(media,challenge,receipt,attestation,public_key,expected_fingerprint,output=None):
    if not isinstance(expected_fingerprint,str) or not HEX.fullmatch(expected_fingerprint):
        raise ValueError('out_of_band_fingerprint_required')
    d,m,c,rp,cp=_input(media,challenge,receipt)
    raw=_file(public_key).read_bytes()
    fingerprint=public_fingerprint(raw)
    if fingerprint!=expected_fingerprint:raise ValueError('untrusted_public_key_fingerprint')
    pk=serialization.load_pem_public_key(raw)
    obj=P.load(_file(attestation))
    if set(obj)!={'signed_payload','signature_ed25519_hex'}:raise ValueError('attestation_shape_invalid')
    b=obj['signed_payload'];s=obj['signature_ed25519_hex']
    if not isinstance(b,dict) or b.get('schema')!=SCHEMA or not isinstance(s,str) or len(s)!=128:
        raise ValueError('attestation_format_invalid')
    try:pk.verify(bytes.fromhex(s),canonical(b))
    except (InvalidSignature,ValueError):raise ValueError('attestation_signature_invalid')
    checks={'challenge_sha256':P.digest(cp),'receipt_sha256':P.digest(rp),
            'challenge_nonce':c['challenge_nonce'],
            'media_manifest_sha256':P.digest(d/'phase96-media-manifest.json'),
            'snapshot_sha256':m['snapshot_sha256'],'snapshot_size':m['snapshot_size'],
            'public_key_fingerprint_sha256':fingerprint,
            'storage_independence':'NOT_PROVEN','encrypted_at_rest':'NOT_PROVEN',
            'host_identity_attested':'NOT_PROVEN','production':'BLOCKED'}
    if any(b.get(k)!=v for k,v in checks.items()):raise ValueError('signed_attestation_context_mismatch')
    result={'schema':REPORT,'status':'ED25519_SIGNATURE_AND_SNAPSHOT_CONTEXT_VERIFIED',
            'signature_validated':True,'trusted_key_fingerprint_matched':True,
            'public_key_fingerprint_sha256':fingerprint,
            'snapshot_sha256':m['snapshot_sha256'],
            'challenge_sha256':P.digest(cp),'receipt_sha256':P.digest(rp),
            'attestation_sha256':P.digest(_file(attestation)),
            'witness_label_operator_supplied':b.get('witness_label_operator_supplied'),
            'external_witness_independence':'NOT_PROVEN',
            'host_identity_attested':'NOT_PROVEN','storage_independence':'NOT_PROVEN',
            'encryption_at_rest':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
            'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','ha':'NOT_PROVEN',
            'dr_ready':False,'production':'BLOCKED',
            'notice':'Signature only confirms control of pinned key; no independent host/hardware provenance.'}
    if output is not None:P._atomic_new(_out(output,d),result)
    return result
