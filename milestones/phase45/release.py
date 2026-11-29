"""Fail-closed release evidence: disposable only; no production approval."""
from __future__ import annotations
import hashlib,json,re
from pathlib import Path

IMAGE_RE = re.compile(r"sha256:[a-f0-9]{64}\Z")
BASE_RE = re.compile(r"nginx:stable-alpine@sha256:[a-f0-9]{64}\Z")
CRITICAL=(
    'milestones/phase32/compose.phase32.yml', 'milestones/phase32/Dockerfile.backend',
    'migrations/0001_foundation.sql',
    'milestones/phase43/Dockerfile.nginx-rootless-https','milestones/phase43/nginx.conf',
    'milestones/phase43/security.py','milestones/phase43/phase43_gate.py',
    'milestones/phase44/lifecycle.py','milestones/phase44/phase44_gate.py',
    'scripts/run-phase43-rootless-regression.py',
    'scripts/run-phase44-rootless-regression.py',
    'scripts/run-phase44-disposable.py',
    'milestones/phase45/release.py', 'milestones/phase45/phase45_gate.py',
    'scripts/run-phase45-release.py',
)
OPEN_BLOCKERS=(
    'Production KMS / secret lifecycle and authorization review',
    'Encrypted durable external backups and independent-host restore evidence',
    'Production RTO/RPO and high-availability failure rehearsal',
    'Signed artifact provenance, independent attestation and SBOM policy',
    'Network exposure controls, monitoring, incident response and approvals',
    'Vulnerability exception review for remaining MEDIUM finding(s)',
)

def sha256(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()

def manifest_for(root:Path,paths=CRITICAL):
    root=root.resolve(); result={}
    for relative in sorted(set(paths)):
        if not isinstance(relative,str) or relative.startswith('/') or '\\' in relative or '..' in Path(relative).parts:
            raise ValueError('unsafe source path')
        entry=root/relative
        if entry.is_symlink() or not entry.is_file() or not entry.resolve().is_relative_to(root):
            raise ValueError('missing/linked/escaped source path: '+relative)
        result[relative]=sha256(entry.read_bytes())
    return result

def check_manifest(root, expected):
    if not isinstance(expected,dict) or set(expected)!=set(CRITICAL):
        raise ValueError('incomplete source manifest')
    if any(not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v) for v in expected.values()):
        raise ValueError('malformed source hashes')
    if manifest_for(Path(root))!=expected:raise ValueError('source digest changed')
    return True

def check_image(data):
    if not isinstance(data,list) or len(data)!=1 or not isinstance(data[0],dict):
        raise ValueError('invalid Docker inspect data')
    d=data[0]; config=d.get('Config') or {}; labels=config.get('Labels') or {}
    image_id=d.get('Id',''); base=labels.get('org.prooflayer.phase43.base-ref','')
    if not isinstance(image_id,str) or not IMAGE_RE.fullmatch(image_id):raise ValueError('invalid image ID')
    if config.get('User')!='101:101':raise ValueError('Nginx is not rootless')
    if labels.get('org.prooflayer.phase43.scope')!='disposable-rootless-https-only':raise ValueError('wrong image scope')
    if not BASE_RE.fullmatch(base):raise ValueError('invalid pinned base')
    return {'id':image_id,'base':base,'user':'101:101'}

def check_phase44_report(report,expected_image):
    if not isinstance(report,dict) or report.get('phase')!=44:raise ValueError('invalid phase44 evidence')
    for field in ('source','image','scan','runtime'):
        if report.get(field)!='PASS':raise ValueError('missing phase44 evidence: '+field)
    if report.get('image_id')!=expected_image:raise ValueError('image/evidence mismatch')
    if report.get('production_ready') is not False or report.get('production')!='BLOCKED':
        raise ValueError('unexpected production approval')
    return True
