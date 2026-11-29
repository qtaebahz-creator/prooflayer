"""ProofLayer Phase48 local build provenance: fail-closed for observable materials.

IMPORTANT: This documents locally observed image identities, not an independent
or reproducible build attestation. The PostgreSQL build contains unpinned bases
and a network clone of gosu. PRODUCTION remains BLOCKED even when verified.
"""
from __future__ import annotations
import base64, hashlib, json, re
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from milestones.phase46.signing import canonical, public_fingerprint
from milestones.phase47.sbom import IMAGES, SOURCES, image_identity, safe_file, sha, verify_index

SCHEMA = 'prooflayer.phase48.local-provenance.v1'
SCOPE = 'DISPOSABLE_LOCAL_OBSERVATION_ONLY'
SHA_RE = re.compile(r'[0-9a-f]{64}\Z')
IMAGE_RE = re.compile(r'sha256:[0-9a-f]{64}\Z')
# Mandatory inputs to the test environment, independent of Phase47's source list.
MATERIALS = tuple(sorted(set(SOURCES) | {
    'milestones/phase47/phase47_gate.py', 'milestones/phase47/sbom.py', 'milestones/phase47/Dockerfile.postgres-gosu-patched',
    'milestones/phase43/Dockerfile.nginx-rootless-https', 'milestones/phase32/Dockerfile.backend',
    'milestones/phase28/requirements-alpine-py312.lock', 'milestones/phase32/compose.phase32.yml',
    'scripts/run-phase47-patched-integration.py', 'scripts/run-phase47-sbom.py',
    'milestones/phase48/provenance.py','milestones/phase48/phase48_gate.py',
    'scripts/run-phase48-provenance.py','milestones/phase48/README.md',
    'tests/test_phase48_provenance.py',
}))
EVIDENCE = (
    'milestones/phase45/local-reports/phase45-decision.json',
    'milestones/phase46/local-reports/release-signed.json',
    'milestones/phase47/local-reports/patched-postgres-integration.json',
    'milestones/phase47/local-reports/sbom-index.json',
    'milestones/phase47/local-reports/release-sbom-signed.json',
    'milestones/phase47/local-reports/phase47-decision.json',
)
OPEN_BLOCKERS = (
    'PostgreSQL base tags golang:1.26-alpine and postgres:16-alpine are not digest-pinned',
    'gosu repository git tag is cloned over network without a verified source commit',
    'no independently verifiable CI builder identity, isolation or signed build log',
    'no external KMS for signing keys or independently established trust root',
    'no cross-host reproducible-build and binary equivalence evidence',
    'no production disaster recovery, encrypted offsite backups and operator approvals',
)

def material_hashes(root:Path)->dict:
    return {p:sha(safe_file(root,p)) for p in MATERIALS}

def evidence_hashes(root:Path)->dict:
    return {p:sha(safe_file(root,p)) for p in EVIDENCE}

def inspect_identity(inspected:dict)->dict:
    if not isinstance(inspected,list) or len(inspected)!=1 or not isinstance(inspected[0],dict):
        raise ValueError('invalid docker inspect record')
    item=inspected[0]
    digest=image_identity(inspected)
    conf=item.get('Config')
    if not isinstance(conf,dict): raise ValueError('missing image configuration')
    user=conf.get('User','')
    if not isinstance(user,str):raise ValueError('invalid image user')
    labels=conf.get('Labels') or {}
    if not isinstance(labels,dict):raise ValueError('invalid image labels')
    return {'image_id':digest,'user':user,
            'config_digest':sha(canonical({'User':user,'Labels':labels,
                        'Entrypoint':conf.get('Entrypoint'),'Cmd':conf.get('Cmd')}))}

def build_observation(root:Path, images:dict, docker_info:dict, trivy_version:str)->dict:
    if not isinstance(images,dict) or set(images)!=set(IMAGES):raise ValueError('image set mismatch')
    if not isinstance(docker_info,dict):raise ValueError('Docker version missing')
    client=docker_info.get('Client') or {};server=docker_info.get('Server') or {}
    for data in (client,server):
        if not isinstance(data,dict) or not isinstance(data.get('Version'),str) or not data['Version']:
            raise ValueError('Docker version invalid')
    if not isinstance(trivy_version,str) or not re.fullmatch(r'Version: [0-9][^\r\n]{0,50}',trivy_version):
        raise ValueError('Trivy version invalid')
    for role,entry in images.items():
        if not isinstance(entry,dict) or set(entry)!={'tag','image_id','user','config_digest'}:
            raise ValueError('invalid image record')
        if entry['tag']!=IMAGES[role] or not isinstance(entry['image_id'],str) or not IMAGE_RE.fullmatch(entry['image_id']):
            raise ValueError('image identity mismatch')
        if not isinstance(entry['config_digest'],str) or not SHA_RE.fullmatch(entry['config_digest']):
            raise ValueError('config hash invalid')
    if images['proxy']['user']!='101:101':raise ValueError('Nginx rootless image changed')
    return {'schema':SCHEMA,'scope':SCOPE,'build_claim':'LOCAL_OBSERVATION_NOT_INDEPENDENT_BUILD_PROOF',
            'materials':material_hashes(root),'evidence':evidence_hashes(root),'images':images,
            'tools':{'docker_client':client['Version'],'docker_server':server['Version'],
                     'trivy':trivy_version},
            'open_blockers':list(OPEN_BLOCKERS), 'production_ready':False}

def validate_observation(root:Path, report:dict, images:dict, docker_info:dict, trivy_version:str)->bool:
    if not isinstance(report,dict):raise ValueError('provenance report is not an object')
    expected=build_observation(root, images, docker_info,trivy_version)
    if report!=expected:raise ValueError('provenance drift: materials, images, evidence or toolchain changed')
    return True

def sign_observation(observation:dict, private_key:bytes)->dict:
    if not isinstance(observation,dict) or observation.get('schema')!=SCHEMA or observation.get('scope')!=SCOPE or observation.get('production_ready') is not False:
        raise ValueError('invalid observation to sign')
    private=serialization.load_pem_private_key(private_key,password=None)
    if not isinstance(private,Ed25519PrivateKey):raise ValueError('expected Ed25519 signer')
    return {'attestation':observation,'signature_b64':base64.b64encode(private.sign(canonical(observation))).decode('ascii'),
            'signer_public_key_fingerprint':public_fingerprint(private.public_key())}

def verify_observation(signed:dict, trusted_key:bytes, root:Path, images:dict,docker_info:dict,trivy_version:str)->bool:
    if not isinstance(signed,dict) or set(signed)!={'attestation','signature_b64','signer_public_key_fingerprint'}:
        raise ValueError('invalid provenance signature bundle')
    pub=serialization.load_pem_public_key(trusted_key)
    if not isinstance(pub,Ed25519PublicKey):raise ValueError('expected trusted Ed25519 public key')
    if signed['signer_public_key_fingerprint']!=public_fingerprint(pub):
        raise ValueError('untrusted signer')
    try:
        sig=base64.b64decode(signed['signature_b64'],validate=True)
        if len(sig)!=64:raise ValueError('invalid signature length')
        pub.verify(sig,canonical(signed['attestation']))
    except (ValueError,TypeError,InvalidSignature) as exc:
        raise ValueError('provenance signature invalid') from exc
    validate_observation(root,signed['attestation'],images,docker_info,trivy_version)
    return True

def verify_upstream(root:Path, trusted_key:bytes, images:dict)->bool:
    signed=json.loads(safe_file(root,'milestones/phase47/local-reports/release-sbom-signed.json'))
    phase47=json.loads(safe_file(root,'milestones/phase47/local-reports/phase47-decision.json'))
    if (phase47.get('phase')!=47 or phase47.get('sbom')!='PASS' or phase47.get('signature')!='VERIFIED'
        or phase47.get('production_ready') is not False or phase47.get('production')!='BLOCKED'):
        raise ValueError('Phase47 signed SBOM verification gate not PASS')
    ids={role:row['image_id'] for role,row in images.items()}
    verify_index(signed,trusted_key,root,ids)
    index=json.loads(safe_file(root,'milestones/phase47/local-reports/sbom-index.json'))
    if signed['attestation']!=index:raise ValueError('SBOM index not equal to signed attestation')
    return True
