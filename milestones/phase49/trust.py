"""Phase49: externally anchored, scoped Ed25519 key authorization and revocation.

LOCAL TEST-SCOPE ONLY. A signed registry does NOT prevent replay/rollback of an old
registry; live operator trust anchors, KMS, secure time and monotonic log are absent.
Private keys are never stored inside this project or registry.
"""
from __future__ import annotations
import base64, datetime as dt, hashlib, json, re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from milestones.phase46.signing import canonical,public_fingerprint

SCHEMA='prooflayer.phase49.local-trust-registry.v1'
SCOPE='DISPOSABLE_LOCAL_SIGNING_ONLY'
ALLOWED=('phase46.release','milestones.phase47.sbom','milestones.phase48.provenance')
HEX64=re.compile(r'sha256:[0-9a-f]{64}\Z')
UTC=dt.timezone.utc

def parse_time(s):
    if not isinstance(s,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',s):
        raise ValueError('timestamp must be UTC ISO8601 seconds Z')
    try:t=dt.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)
    except ValueError as exc:raise ValueError('invalid UTC timestamp') from exc
    return t

def utc_string(t):
    if t.tzinfo is None:raise ValueError('timezone required')
    return t.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')

def load_public(pem:bytes):
    p=serialization.load_pem_public_key(pem)
    if not isinstance(p,Ed25519PublicKey):raise ValueError('only Ed25519 public key allowed')
    return p

def load_private(pem:bytes):
    p=serialization.load_pem_private_key(pem,password=None)
    if not isinstance(p,Ed25519PrivateKey):raise ValueError('only Ed25519 private key allowed')
    return p

def fingerprint(pem):return public_fingerprint(load_public(pem))

def ensure_key_pair(root_private:bytes,root_public:bytes):
    priv=load_private(root_private)
    if public_fingerprint(priv.public_key()) != fingerprint(root_public):
        raise ValueError('root signing key does not match independently provided trust anchor')
    return priv

def key_row(public:bytes, scopes:list[str],not_before:str,not_after:str,status='active'):
    fp=fingerprint(public)
    if not isinstance(scopes,list) or not scopes or len(scopes)!=len(set(scopes)) or any(s not in ALLOWED for s in scopes):
        raise ValueError('invalid key scope')
    start,end=parse_time(not_before),parse_time(not_after)
    if start>=end:raise ValueError('invalid key validity window')
    if status not in ('active','revoked'):raise ValueError('invalid status')
    return {'fingerprint':fp,'public_pem':public.decode('ascii'),
            'scopes':sorted(scopes),'not_before':not_before,'not_after':not_after,'status':status}

def validate_registry(document):
    if not isinstance(document,dict) or set(document)!={'schema','scope','sequence','root_fingerprint','keys','production_ready'}:
        raise ValueError('malformed registry')
    if document['schema']!=SCHEMA or document['scope']!=SCOPE or document['production_ready'] is not False:
        raise ValueError('invalid registry scope / readiness')
    if type(document['sequence']) is not int or document['sequence']<1:raise ValueError('invalid sequence')
    root=document['root_fingerprint']
    if not isinstance(root,str) or not HEX64.fullmatch(root):raise ValueError('invalid root fingerprint')
    keys=document['keys']
    if not isinstance(keys,list) or not keys:raise ValueError('empty registry')
    fps=[]
    for row in keys:
        if not isinstance(row,dict) or set(row)!={'fingerprint','public_pem','scopes','not_before','not_after','status'}:
            raise ValueError('malformed registry key')
        if key_row(row['public_pem'].encode('ascii'),row['scopes'],row['not_before'],row['not_after'],row['status'])!=row:
            raise ValueError('non-canonical registry key')
        if row['fingerprint']==root:raise ValueError('root and delegated key must differ')
        fps.append(row['fingerprint'])
    if len(fps)!=len(set(fps)) or fps!=sorted(fps):raise ValueError('duplicate or unordered key')
    return document

def initial_registry(root_public:bytes,release_public:bytes,start:str,end:str):
    root=fingerprint(root_public)
    row=key_row(release_public,list(ALLOWED),start,end)
    return validate_registry({'schema':SCHEMA,'scope':SCOPE,'sequence':1,'root_fingerprint':root,
                              'keys':[row],'production_ready':False})

def sign_registry(registry:dict,root_private:bytes,root_public:bytes):
    validate_registry(registry)
    priv=ensure_key_pair(root_private,root_public)
    if registry['root_fingerprint']!=fingerprint(root_public):raise ValueError('wrong trust root')
    return {'registry':registry,'root_signature_b64':base64.b64encode(priv.sign(canonical(registry))).decode('ascii')}

def verify_registry(signed:dict,root_public:bytes):
    if not isinstance(signed,dict) or set(signed)!={'registry','root_signature_b64'}:raise ValueError('malformed signed registry')
    root=load_public(root_public)
    registry=validate_registry(signed['registry'])
    if registry['root_fingerprint']!=fingerprint(root_public):raise ValueError('untrusted root')
    try:
        sig=base64.b64decode(signed['root_signature_b64'],validate=True)
        if len(sig)!=64:raise ValueError('invalid signature size')
        root.verify(sig,canonical(registry))
    except (ValueError,InvalidSignature,TypeError) as exc:
        raise ValueError('invalid registry signature') from exc
    return registry

def authorize(registry:dict,public_pem:bytes,scope:str,when:dt.datetime):
    validate_registry(registry)
    if scope not in ALLOWED:raise ValueError('scope not allowed')
    if when.tzinfo is None:raise ValueError('timezone required')
    fp=fingerprint(public_pem)
    rows=[r for r in registry['keys'] if r['fingerprint']==fp]
    if len(rows)!=1:raise ValueError('signer not in trusted registry')
    row=rows[0]
    if row['status']!='active':raise ValueError('signing key revoked')
    if scope not in row['scopes']:raise ValueError('signing scope denied')
    if not(parse_time(row['not_before']) <= when.astimezone(UTC) < parse_time(row['not_after'])):
        raise ValueError('signing key outside validity window')
    return True

def rotate(registry:dict,old_pem:bytes,new_pem:bytes,start:str,end:str):
    registry=validate_registry(registry)
    oldfp=fingerprint(old_pem);newfp=fingerprint(new_pem)
    if oldfp==newfp:raise ValueError('rotation requires distinct key')
    rows=[r.copy() for r in registry['keys']]
    old=next((r for r in rows if r['fingerprint']==oldfp),None)
    if old is None or old['status']!='active':raise ValueError('old signing key not active')
    if any(r['fingerprint']==newfp for r in rows):raise ValueError('new key already enrolled')
    old['status']='revoked'
    rows.append(key_row(new_pem,old['scopes'],start,end))
    return validate_registry({**registry,'sequence':registry['sequence']+1,'keys':sorted(rows,key=lambda r:r['fingerprint'])})

def revoke(registry:dict,public_pem:bytes):
    registry=validate_registry(registry)
    fp=fingerprint(public_pem);rows=[r.copy() for r in registry['keys']]
    found=next((r for r in rows if r['fingerprint']==fp),None)
    if found is None or found['status']!='active':raise ValueError('key not active')
    found['status']='revoked'
    return validate_registry({**registry,'sequence':registry['sequence']+1,'keys':rows})

def verify_signed_release_attestations(registry:dict,release_public:bytes,phase46:dict,phase47:dict,phase48:dict,when:dt.datetime):
    # Authorization belongs to a separate root-signed registry; existing upstream
    # signature validation must be called by the operational gate before this.
    authorize(registry,release_public,'phase46.release',when)
    authorize(registry,release_public,'milestones.phase47.sbom',when)
    authorize(registry,release_public,'milestones.phase48.provenance',when)
    expected=fingerprint(release_public)
    for data in (phase46,phase47,phase48):
        if not isinstance(data,dict) or data.get('signer_public_key_fingerprint')!=expected:
            raise ValueError('upstream signer identity mismatch')
    return True
