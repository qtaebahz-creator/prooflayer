"""Fail-closed, evidence-only Phase41 release governance checks (no deployment)."""
from __future__ import annotations
import hashlib
import json
import re
from pathlib import Path

SHA = re.compile(r"^[0-9a-f]{64}$")
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
BASE_REF = re.compile(r"^nginx:stable-alpine@sha256:[0-9a-f]{64}$")

CRITICAL = (
    "milestones/phase40/Dockerfile.nginx-candidate", "milestones/phase40/nginx.conf",
    "milestones/phase40/dr_checks.py", "milestones/phase40/phase40_gate.py",
    "scripts/run-phase40-disposable.py", "scripts/run-phase36-nginx-regression.py",
    "milestones/phase32/compose.phase32.yml", "milestones/phase32/Dockerfile.backend",
    "migrations/0001_foundation.sql",
)

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def create_manifest(root:Path, paths):
    records={}
    for relative in sorted(set(paths)):
        if not isinstance(relative,str) or not relative or relative.startswith('/') or '\\' in relative:
            raise ValueError('unsafe manifest path')
        path=Path(relative)
        if '..' in path.parts or path.is_absolute():
            raise ValueError('unsafe manifest path')
        resolved=(root/path).resolve()
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file() or (root/path).is_symlink():
            raise ValueError('manifest path missing or linked: '+relative)
        records[relative]=sha256_bytes(resolved.read_bytes())
    return records

def verify_manifest(root, manifest):
    if not isinstance(manifest,dict) or not manifest:
        raise ValueError('missing manifest')
    if any(not isinstance(k,str) or not isinstance(v,str) or not SHA.fullmatch(v) for k,v in manifest.items()):
        raise ValueError('malformed manifest')
    actual=create_manifest(root, manifest)
    if actual!=manifest:
        raise ValueError('source integrity mismatch')
    if any(x not in manifest for x in CRITICAL):
        raise ValueError('critical source omitted from manifest')
    return True

def check_phase40_report(data, expected_image_id):
    if not isinstance(data,dict) or data.get('phase')!=40:
        raise ValueError('missing Phase40 evidence')
    for key in ('scan','runtime','container_recovery','scratch_restore'):
        if data.get(key)!='PASS':
            raise ValueError('Phase40 proof incomplete: '+key)
    if data.get('production_ready') is not False or data.get('production')!='BLOCKED':
        raise ValueError('unexpected production approval')
    if not IMAGE_ID.fullmatch(expected_image_id) or data.get('image_id')!=expected_image_id:
        raise ValueError('evidence/image mismatch')
    if not BASE_REF.fullmatch(data.get('base_ref','')):
        raise ValueError('unpinned base image')
    observations=data.get('observations',{})
    if observations.get('snapshot_integrity')!='PASS' or observations.get('production_rpo_rto')!='NOT_ESTABLISHED':
        raise ValueError('invalid DR observation')
    for k in ('container_recovery_seconds','scratch_restore_seconds'):
        v=observations.get(k)
        if isinstance(v,bool) or not isinstance(v,(int,float)) or v<0 or v>86400:
            raise ValueError('invalid timing: '+k)
    return True

def compose_controls(compose):
    # This check is scoped ONLY to the known disposable fixture, not a production security audit.
    if not isinstance(compose,str):raise ValueError('missing compose')
    need=('127.0.0.1:18443:8443','internal: true','/var/lib/postgresql/data','no-new-privileges:true',
          'prooflayer_phase21_disposable','POSTGRES_PASSWORD:','read_only: true')
    missing=[x for x in need if x not in compose]
    if missing:raise ValueError('disposable controls missing: '+', '.join(missing))
    pg=compose.split('  postgres:',1)[1].split('  seed:',1)[0]
    if 'ports:' in pg or 'volumes:' not in pg or 'tmpfs:' not in pg:
        raise ValueError('postgres must stay unexposed and temporary')
    return True

def check_image_inspect(data, expected_id):
    if not isinstance(data,list) or len(data)!=1 or not isinstance(data[0],dict):
        raise ValueError('invalid image inspect')
    x=data[0]
    if x.get('Id')!=expected_id or not IMAGE_ID.fullmatch(expected_id):
        raise ValueError('local image identity mismatch')
    labels=(x.get('Config') or {}).get('Labels') or {}
    if not BASE_REF.fullmatch(labels.get('org.prooflayer.phase40.base-ref','')):
        raise ValueError('missing pinned base ref')
    config=x.get('Config') or {}
    # Record any privilege issue as a blocker, not a false PASS.
    user=config.get('User') or ''
    return {'user':user,'nonroot':bool(user and user not in ('root','0','0:0')),
            'base_ref':labels['org.prooflayer.phase40.base-ref']}

PRODUCTION_OPEN_ITEMS=(
    'External durable encrypted offsite backup and tested independent-host recovery',
    'Production secret/KMS ownership, rotation and access review',
    'Real-world RPO/RTO/SLO targets and load/failure testing',
    'Signed image provenance/SBOM and approved vulnerability exceptions',
    'Deployment infrastructure, network policy, observability and incident response',
    'Change approvals and production rollback rehearsal',
)
