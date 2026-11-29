"""ProofLayer Phase47: fail-closed SBOM and release evidence validation (disposable scope).

SBOM inventory is not an attestation that all software is safe. Do not use for production approval.
"""
from __future__ import annotations
import hashlib, json, re
from pathlib import Path
from milestones.phase46.signing import canonical, public_fingerprint

HEX = re.compile(r'[0-9a-f]{64}\Z')
LOCK_LINE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!_-]*) --hash=sha256:([0-9a-f]{64})$')
IMAGES = {
    'backend': 'prooflayer-phase32-backend:local',
    'postgres': 'prooflayer-phase32-postgres:patched',
    'proxy': 'prooflayer-phase43-nginx:test',
}
SOURCES = ('milestones/phase47/sbom.py','milestones/phase47/phase47_gate.py','scripts/run-phase47-sbom.py',
           'milestones/phase47/README.md','tests/test_phase47_sbom.py',
           'milestones/phase28/requirements-alpine-py312.lock','milestones/phase32/Dockerfile.backend',
           'milestones/phase32/compose.phase32.yml','milestones/phase47/Dockerfile.postgres-gosu-patched',
           'scripts/run-phase47-patched-regression.py','scripts/run-phase47-patched-integration.py',
           'milestones/phase43/Dockerfile.nginx-rootless-https',
           'milestones/phase43/nginx.conf','milestones/phase43/security.py','milestones/phase44/lifecycle.py',
           'milestones/phase44/phase44_gate.py','milestones/phase45/release.py','milestones/phase45/phase45_gate.py',
           'milestones/phase45/source-manifest.json','milestones/phase46/signing.py','milestones/phase46/phase46_gate.py')
SCHEMA = 'prooflayer.phase47.sbom-attestation.v1'

def sha(data:bytes)->str: return hashlib.sha256(data).hexdigest()

def json_evidence_bytes(document)->bytes:
    """Serialize evidence as exact UTF-8/LF bytes on Windows and Linux alike."""
    return (json.dumps(document, ensure_ascii=False, indent=2) + '\n').encode('utf-8')

def safe_file(root:Path, rel:str)->bytes:
    if not isinstance(rel,str) or not rel or rel.startswith('/') or '\\' in rel or '..' in Path(rel).parts:
        raise ValueError('unsafe path')
    p = root/rel
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()):
        raise ValueError('missing/linked source: '+rel)
    return p.read_bytes()

def locked_wheels(root:Path):
    lock = safe_file(root,'milestones/phase28/requirements-alpine-py312.lock').decode('utf-8')
    wheels = root/'milestones/phase28/alpine-wheelhouse'
    if not wheels.is_dir() or wheels.is_symlink(): raise ValueError('wheelhouse missing')
    result={}; expected_files=set()
    lines=[s.strip() for s in lock.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    if not lines: raise ValueError('empty lock')
    for line in lines:
        m=LOCK_LINE.fullmatch(line)
        if not m: raise ValueError('unpinned or malformed lock line')
        name,version,digest=m.groups(); norm=re.sub(r'[-_.]+','-',name).lower()
        if norm in result: raise ValueError('duplicate normalized dependency')
        candidates=[]
        for f in wheels.iterdir():
            if f.is_symlink() or not f.is_file() or f.suffix!='.whl': raise ValueError('unexpected wheelhouse entry')
            parts=f.name.split('-')
            if len(parts)<5: raise ValueError('invalid wheel filename')
            wheel_name=re.sub(r'[-_.]+','-',parts[0]).lower()
            if wheel_name==norm and parts[1]==version:candidates.append(f)
        if len(candidates)!=1:raise ValueError('missing or duplicate locked wheel: '+name)
        f=candidates[0]
        if sha(f.read_bytes())!=digest:raise ValueError('wheel digest mismatch: '+name)
        expected_files.add(f.name)
        result[norm]={'name':name,'version':version,'hash':digest,'wheel':f.name}
    if {f.name for f in wheels.iterdir()}!=expected_files:raise ValueError('unlocked wheel found')
    return dict(sorted(result.items()))

def python_sbom(wheels):
    comps=[]
    for norm, row in sorted(wheels.items()):
        comps.append({'type':'library','name':norm,'version':row['version'],
            'bom-ref':f'pkg:pypi/{norm}@{row["version"]}',
            'purl':f'pkg:pypi/{norm}@{row["version"]}',
            'hashes':[{'alg':'SHA-256','content':row['hash']}],
            'properties':[{'name':'prooflayer:wheel-file','value':row['wheel']} ]})
    return {'bomFormat':'CycloneDX','specVersion':'1.5','version':1,
         'metadata':{'component':{'type':'application','name':'prooflayer-alpine-python-wheelhouse'}},
         'components':comps}

def validate_python_sbom(document,wheels):
    if document!=python_sbom(wheels):raise ValueError('Python SBOM does not match locked wheelhouse')
    return True

def validate_image_sbom(data):
    if not isinstance(data,dict) or data.get('bomFormat')!='CycloneDX' or data.get('specVersion') not in ('1.4','1.5','1.6','1.7'):
        raise ValueError('invalid CycloneDX image document (supported specVersions: 1.4, 1.5, 1.6, 1.7)')
    comps=data.get('components')
    if not isinstance(comps,list) or not comps:raise ValueError('image SBOM has no components')
    refs=set()
    for c in comps:
        if not isinstance(c,dict) or c.get('type') not in ('application','library','framework','operating-system','container','file','firmware','device','device-driver','cryptographic-asset','data','machine-learning-model'):
            raise ValueError('invalid component type')
        if not isinstance(c.get('name'),str) or not c['name'].strip():raise ValueError('unnamed component')
        ref=c.get('bom-ref')
        if ref is not None:
            if not isinstance(ref,str) or ref in refs:raise ValueError('duplicate/invalid bom-ref')
            refs.add(ref)
    return len(comps)

def validate_vulnerabilities(data):
    if not isinstance(data,dict) or not isinstance(data.get('Results'),list) or not data['Results']:
        raise ValueError('missing Trivy vulnerability results')
    found=[]
    for r in data['Results']:
        if not isinstance(r,dict):raise ValueError('malformed Trivy result')
        v=r.get('Vulnerabilities') or []
        if not isinstance(v,list):raise ValueError('invalid vulnerability list')
        for item in v:
            if not isinstance(item,dict) or not isinstance(item.get('VulnerabilityID'),str):raise ValueError('invalid CVE')
            severity=item.get('Severity','UNKNOWN')
            if severity not in ('LOW','MEDIUM','HIGH','CRITICAL','UNKNOWN'):raise ValueError('invalid severity')
            found.append({'id':item['VulnerabilityID'],'severity':severity})
    if any(x['severity'] in ('HIGH','CRITICAL','UNKNOWN') for x in found):raise ValueError('high/critical/unknown vulnerability found')
    return found

def image_identity(inspected):
    if not isinstance(inspected,list) or len(inspected)!=1 or not isinstance(inspected[0],dict):raise ValueError('invalid Docker inspect')
    value=inspected[0].get('Id')
    if not isinstance(value,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',value):raise ValueError('invalid Docker image digest')
    return value

def read_manifest(root:Path, manifest:dict, actual_images:dict):
    if not isinstance(manifest,dict) or set(manifest)!= {'schema','scope','sources','python_sbom','images','phase46_bundle_sha256','phase45_evidence_sha256','phase47_integration_sha256'}:raise ValueError('invalid SBOM manifest shape')
    if manifest['schema']!=SCHEMA or manifest['scope']!='DISPOSABLE_ONLY':raise ValueError('SBOM scope wrong')
    if not isinstance(manifest['sources'],dict) or set(manifest['sources'])!=set(SOURCES):raise ValueError('missing critical sources')
    for name in SOURCES:
        if manifest['sources'][name]!=sha(safe_file(root,name)):raise ValueError('source drift: '+name)
    for key in ('phase46_bundle_sha256','phase45_evidence_sha256','phase47_integration_sha256'):
        if not isinstance(manifest[key],str) or not HEX.fullmatch(manifest[key]):raise ValueError('invalid '+key)
    if manifest['phase46_bundle_sha256']!=sha(safe_file(root,'milestones/phase46/local-reports/release-signed.json')):raise ValueError('Phase46 signature bundle changed')
    if manifest['phase45_evidence_sha256']!=sha(safe_file(root,'milestones/phase45/local-reports/phase45-decision.json')):raise ValueError('Phase45 evidence changed')
    if manifest['phase47_integration_sha256']!=sha(safe_file(root,'milestones/phase47/local-reports/patched-postgres-integration.json')):raise ValueError('Phase47 patched PostgreSQL integration evidence changed')
    if manifest['python_sbom']!='milestones/phase47/local-reports/python.cdx.json':raise ValueError('invalid python SBOM location')
    validate_python_sbom(json.loads(safe_file(root,manifest['python_sbom'])), locked_wheels(root))
    if not isinstance(manifest['images'],dict) or set(manifest['images'])!=set(IMAGES):raise ValueError('missing image SBOM')
    for role,tag in IMAGES.items():
        entry=manifest['images'][role]
        if not isinstance(entry,dict) or set(entry)!= {'tag','image_id','sbom_file','sbom_sha256','scan_file','scan_sha256','component_count','findings'}:raise ValueError('invalid image manifest entry')
        if entry['tag']!=tag or entry['image_id']!=actual_images.get(role):raise ValueError('image drift '+role)
        sbompath=f'milestones/phase47/local-reports/{role}.cdx.json';scanpath=f'milestones/phase47/local-reports/{role}.trivy.json'
        if entry['sbom_file']!=sbompath or entry['scan_file']!=scanpath:raise ValueError('unexpected evidence path')
        sbomdata=safe_file(root,sbompath); scandata=safe_file(root,scanpath)
        if entry['sbom_sha256']!=sha(sbomdata) or entry['scan_sha256']!=sha(scandata):raise ValueError('SBOM or scan file altered')
        if entry['component_count']!=validate_image_sbom(json.loads(sbomdata)):raise ValueError('component count changed')
        if entry['findings']!=validate_vulnerabilities(json.loads(scandata)):raise ValueError('findings mismatch')
    return True

def build_manifest(root, images,entries):
    return {'schema':SCHEMA,'scope':'DISPOSABLE_ONLY',
        'sources':{name:sha(safe_file(root,name)) for name in SOURCES},
        'python_sbom':'milestones/phase47/local-reports/python.cdx.json',
        'images':entries,
        'phase46_bundle_sha256':sha(safe_file(root,'milestones/phase46/local-reports/release-signed.json')),
        'phase45_evidence_sha256':sha(safe_file(root,'milestones/phase45/local-reports/phase45-decision.json')),
        'phase47_integration_sha256':sha(safe_file(root,'milestones/phase47/local-reports/patched-postgres-integration.json'))}

def signed_index(index, private_pem):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=serialization.load_pem_private_key(private_pem,password=None)
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('expected Ed25519 signing key')
    import base64
    return {'attestation':index,'signature_b64':base64.b64encode(key.sign(canonical(index))).decode('ascii'),
            'signer_public_key_fingerprint':public_fingerprint(key.public_key())}

def verify_index(bundle, trusted_pem, root, actual_images):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    import base64
    if not isinstance(bundle,dict) or set(bundle)!= {'attestation','signature_b64','signer_public_key_fingerprint'}:raise ValueError('malformed signature bundle')
    key=serialization.load_pem_public_key(trusted_pem)
    if not isinstance(key,Ed25519PublicKey):raise ValueError('expected Ed25519 trust key')
    if public_fingerprint(key)!=bundle['signer_public_key_fingerprint']:raise ValueError('untrusted signing key')
    try:
        sig=base64.b64decode(bundle['signature_b64'],validate=True)
        if len(sig)!=64:raise ValueError('signature length invalid')
        key.verify(sig,canonical(bundle['attestation']))
    except (InvalidSignature,ValueError,TypeError) as exc:raise ValueError('signature invalid') from exc
    read_manifest(root,bundle['attestation'],actual_images)
    return True
