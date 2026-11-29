"""Detached Ed25519 release attestation. No shipped signing key or trust root."""
from __future__ import annotations
import base64, hashlib, json, re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DIGEST=re.compile(r'sha256:[0-9a-f]{64}\Z')
HEX=re.compile(r'[0-9a-f]{64}\Z')

def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode('utf-8')

def hash_bytes(b):return hashlib.sha256(b).hexdigest()

def public_fingerprint(public_key):
    raw=public_key.public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
    return 'sha256:'+hash_bytes(raw)

def create_keys(directory:Path):
    directory=Path(directory)
    if directory.exists():
        raise ValueError('refusing existing key directory')
    if directory.resolve().is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError('key directory must remain outside project')
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    private=Ed25519PrivateKey.generate()
    key=private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    pub=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    private_file=directory/'signing-private.pem'; public_file=directory/'trusted-public.pem'
    with private_file.open('xb') as f:f.write(key)
    private_file.chmod(0o600)
    with public_file.open('xb') as f:f.write(pub)
    return public_fingerprint(private.public_key())

def require_attestation(data):
    if not isinstance(data,dict) or set(data)!={'schema','source_sha256','image_id','base_ref','phase45_evidence_sha256','scope'}:raise ValueError('invalid attestation fields')
    if data['schema']!='prooflayer.phase46.attestation.v1' or data['scope']!='DISPOSABLE_ONLY':raise ValueError('unexpected attestation scope')
    for key in ('source_sha256','phase45_evidence_sha256'):
        if not isinstance(data[key],str) or not HEX.fullmatch(data[key]):raise ValueError('invalid digest: '+key)
    if not isinstance(data['image_id'],str) or not DIGEST.fullmatch(data['image_id']):raise ValueError('invalid image ID')
    if not isinstance(data['base_ref'],str) or not re.fullmatch('nginx:stable-alpine@sha256:[0-9a-f]{64}',data['base_ref']):raise ValueError('invalid base reference')
    return data

def build_attestation(root:Path, image:dict, phase45:dict):
    from milestones.phase45.release import check_phase44_report # imported to ensure bundled dependency exists
    root=Path(root)
    if phase45.get('phase')!=45 or phase45.get('evidence')!='PASS' or phase45.get('fresh_phase44')!='PASS' or phase45.get('production')!='BLOCKED' or phase45.get('production_ready') is not False:
        raise ValueError('fresh Phase45 disposable evidence not PASS')
    if phase45.get('image_id')!=image['id'] or phase45.get('base_ref')!=image['base']:
        raise ValueError('evidence/image identity mismatch')
    m=(root/'milestones/phase45/source-manifest.json').read_bytes()
    e=(root/'milestones/phase45/local-reports/phase45-decision.json').read_bytes()
    if json.loads(e)!=phase45:raise ValueError('evidence changed while constructing attestation')
    return require_attestation({'schema':'prooflayer.phase46.attestation.v1','scope':'DISPOSABLE_ONLY','source_sha256':hash_bytes(m),
      'image_id':image['id'],'base_ref':image['base'],'phase45_evidence_sha256':hash_bytes(e)})

def sign_attestation(attestation, private_pem:bytes):
    payload=canonical(require_attestation(attestation))
    key=serialization.load_pem_private_key(private_pem,password=None)
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('signing key must be Ed25519')
    signature=key.sign(payload)
    return {'attestation':attestation,'signature_b64':base64.b64encode(signature).decode('ascii'), 'signer_public_key_fingerprint':public_fingerprint(key.public_key())}

def verify_bundle(bundle, trusted_public_pem:bytes, root:Path, actual_image:dict, evidence:dict):
    if not isinstance(bundle,dict) or set(bundle)!={'attestation','signature_b64','signer_public_key_fingerprint'}:raise ValueError('invalid signed bundle fields')
    att=require_attestation(bundle['attestation'])
    key=serialization.load_pem_public_key(trusted_public_pem)
    if not isinstance(key,Ed25519PublicKey):raise ValueError('trusted key must be Ed25519')
    if bundle['signer_public_key_fingerprint']!=public_fingerprint(key):raise ValueError('untrusted signer')
    sig=bundle['signature_b64']
    if not isinstance(sig,str):raise ValueError('invalid signature')
    try:
        decoded=base64.b64decode(sig,validate=True)
        if len(decoded)!=64:raise ValueError('invalid signature length')
        key.verify(decoded,canonical(att))
    except (InvalidSignature,ValueError) as exc:raise ValueError('invalid Ed25519 signature') from exc
    expected=build_attestation(root,actual_image,evidence)
    if att!=expected:raise ValueError('signed material no longer matches source, image or evidence')
    return True
