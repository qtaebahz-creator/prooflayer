"""Phase95: offline snapshot export and isolated restored readback.

The destination path may be on external storage, but software cannot verify
an independently powered/off-host fault domain from a Windows drive/path.
No cleanup, pruning, source Docker operations, or automatic production promotion.
Snapshot is SENSITIVE and MUST be encrypted/protected by the operator.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
from milestones.phase92 import restore as P
from milestones.phase93 import portability as Q
from milestones.phase94 import audit as A

SCHEMA='prooflayer-phase95-offhost-export-v1'
RECEIPT='prooflayer-phase95-restore-receipt-v1'

def policy():
    return {'phase':95,'off_host':'NOT_PROVEN','physical_storage_loss_recovery':'NOT_PROVEN',
            'independent_fault_domain':'NOT_PROVEN','external_attestation':'NOT_PROVEN',
            'dr_ready':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
            'production':'BLOCKED','production_ready':False,
            'automatic_cleanup':False,'source_cluster_modified':False,
            'phase92_phase93_modified':False,'fencing_executed':False}

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()

def seal(obj):
    return hashlib.sha256(canonical({k:v for k,v in obj.items() if k!='seal_sha256'})).hexdigest()

def _existing_dir(path):
    raw=pathlib.Path(path)
    if raw.is_symlink() or not raw.is_dir():raise ValueError('workspace_missing_or_symlink')
    return raw.resolve(strict=True)

def _new_dir(path,forbidden):
    p=pathlib.Path(path)
    if p.exists() or p.is_symlink():raise ValueError('destination_must_not_exist')
    if not p.parent.is_dir() or p.parent.is_symlink():raise ValueError('destination_parent_missing_or_symlink')
    resolved=p.resolve(strict=False)
    for base in forbidden:
        root=pathlib.Path(base).resolve(strict=True)
        if resolved==root or resolved in root.parents or root in resolved.parents:
            raise ValueError('destination_overlaps_verified_workspaces')
    if any(x.lower() in ('restore-root','restore-data','phase87-disposable-lab') for x in resolved.parts):
        raise ValueError('destination_in_lab_or_restore_data')
    return resolved

def _exclusive_copy(src,dst):
    if pathlib.Path(src).is_symlink() or not pathlib.Path(src).is_file():
        raise ValueError('source_file_missing_or_symlink')
    if dst.exists() or dst.is_symlink():raise ValueError('destination_file_exists')
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)
    with open(src,'rb') as reader,os.fdopen(os.open(dst,flags,0o600),'wb') as writer:
        shutil.copyfileobj(reader,writer,1024*1024)
        writer.flush();os.fsync(writer.fileno())

def _verified_sources(p92,p93,audit):
    s=_existing_dir(p92);d=_existing_dir(p93)
    a=pathlib.Path(audit)
    if a.is_symlink() or not a.is_file():raise ValueError('phase94_audit_missing')
    evidence=A.verify_report(a,s,d)
    if evidence['status']!='AUDIT_PASS_DR_NOT_READY' or evidence['production']!='BLOCKED':
        raise ValueError('invalid_phase94_audit_verdict')
    source=Q.inspect_transfer(d)
    if source['snapshot_sha256']!=evidence['recovery_evidence']['snapshot_sha256']:
        raise ValueError('snapshot_not_in_phase94_audit')
    return s,d,a.resolve(strict=True),source,evidence

def export(p92,p93,audit,destination):
    s,d,report,source,_=_verified_sources(p92,p93,audit)
    old_v=P.load(d/'phase93-verification-evidence.json')
    dest=_new_dir(destination,[s,d])
    dest.mkdir(mode=0o700)
    # Deliberately preserve partial exports on errors for diagnosis.
    for name in ('snapshot.db','snapshot-evidence.json'):
        _exclusive_copy(d/name,dest/name)
    for name in ('snapshot.db','snapshot-evidence.json'):
        if P.digest(d/name)!=P.digest(dest/name):raise ValueError('export_readback_digest_mismatch')
    manifest={'schema':SCHEMA,'stage':'exported','status':'COPY_VERIFIED_PATH_ONLY',
              'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
              'snapshot_sha256':source['snapshot_sha256'],
              'snapshot_size':(dest/'snapshot.db').stat().st_size,
              'snapshot_evidence_sha256':P.digest(dest/'snapshot-evidence.json'),
              'source_phase94_audit_sha256':P.digest(report),
              'source_phase93_workspace':str(d),
              'source_cluster_id':source['source_cluster_id'],
              'prior_phase92_cluster_id':source['phase92_restored_cluster_id'],
              'prior_phase93_cluster_id':old_v['new_restored_cluster_id'],
              'prior_phase93_container':old_v['new_restored_container'],
              'test_value_sha256':source['test_value_sha256'],
              'destination_path':str(dest),
              'storage_independence':'OPERATOR_MUST_VERIFY_EXTERNALLY',
              'sensitive_unencrypted_snapshot':True,**policy()}
    manifest['seal_sha256']=seal(manifest)
    P._atomic_new(dest/'phase95-export-manifest.json',manifest)
    return manifest

def verify_export(destination):
    d=_existing_dir(destination)
    manifest=P.load(d/'phase95-export-manifest.json')
    if manifest.get('schema')!=SCHEMA or manifest.get('stage')!='exported' or \
       manifest.get('status')!='COPY_VERIFIED_PATH_ONLY' or \
       manifest.get('seal_sha256')!=seal(manifest):
        raise ValueError('invalid_export_manifest_or_seal')
    if manifest.get('production')!='BLOCKED' or manifest.get('off_host')!='NOT_PROVEN':
        raise ValueError('export_overclaims_readiness')
    if manifest['destination_path']!=str(d):raise ValueError('export_path_changed')
    snap=d/'snapshot.db';metadata=d/'snapshot-evidence.json'
    if snap.is_symlink() or metadata.is_symlink():raise ValueError('export_contains_symlink')
    src=P.load(metadata)
    if src.get('schema')!=P.SCHEMA or src.get('stage')!='snapshot':raise ValueError('invalid_snapshot_metadata')
    if P.digest(snap)!=manifest['snapshot_sha256'] or P.digest(metadata)!=manifest['snapshot_evidence_sha256']:
        raise ValueError('export_bytes_changed')
    if snap.stat().st_size!=manifest['snapshot_size'] or src['snapshot_sha256']!=manifest['snapshot_sha256']:
        raise ValueError('export_snapshot_mismatch')
    if src.get('source_cluster_id')!=manifest['source_cluster_id'] or \
       src.get('test_value_sha256')!=manifest['test_value_sha256']:
        raise ValueError('export_snapshot_identity_disagrees')
    return manifest

def retrieve(export_directory,recovery_directory):
    e=verify_export(export_directory)
    d=_existing_dir(export_directory)
    target=_new_dir(recovery_directory,[d])
    target.mkdir(mode=0o700)
    for name in ('snapshot.db','snapshot-evidence.json'):
        _exclusive_copy(d/name,target/name)
        if P.digest(target/name)!=P.digest(d/name):raise ValueError('retrieval_digest_mismatch')
    report={'schema':RECEIPT,'status':'RETRIEVED_LOCAL_READBACK_VERIFIED',
            'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'export_manifest_sha256':P.digest(d/'phase95-export-manifest.json'),
            'snapshot_sha256':e['snapshot_sha256'],
            'test_value_sha256':e['test_value_sha256'],
            'export_path':str(d),'recovery_path':str(target),**policy()}
    report['seal_sha256']=seal(report)
    P._atomic_new(target/'phase95-retrieval-evidence.json',report)
    return report

def _retrieve_verified(workspace):
    w=_existing_dir(workspace)
    r=P.load(w/'phase95-retrieval-evidence.json')
    if r.get('schema')!=RECEIPT or r.get('status')!='RETRIEVED_LOCAL_READBACK_VERIFIED' or seal(r)!=r.get('seal_sha256'):
        raise ValueError('retrieval_receipt_changed')
    if str(w)!=r['recovery_path']:raise ValueError('recovery_path_changed')
    source=verify_export(r['export_path'])
    if r['export_manifest_sha256']!=P.digest(pathlib.Path(r['export_path'])/'phase95-export-manifest.json'):
        raise ValueError('export_manifest_changed')
    for name in ('snapshot.db','snapshot-evidence.json'):
        if (w/name).is_symlink() or P.digest(w/name)!=P.digest(pathlib.Path(r['export_path'])/name):
            raise ValueError('retrieved_bytes_changed')
    if source['snapshot_sha256']!=r['snapshot_sha256'] or source['test_value_sha256']!=r['test_value_sha256']:
        raise ValueError('retrieval_metadata_changed')
    return w,r,source

def restore(workspace):
    w,_,_=_retrieve_verified(workspace)
    return P.restore(w)

def verify_live(workspace):
    w,r,source=_retrieve_verified(workspace)
    result=P.verify_live(w)
    if result['snapshot_sha256']!=source['snapshot_sha256'] or \
       result['test_value_sha256']!=source['test_value_sha256'] or \
       result['restored_cluster_id']==source['source_cluster_id']:
        raise ValueError('restored_key_or_cluster_invalid')
    if result['restored_cluster_id'] in (source['prior_phase92_cluster_id'],source['prior_phase93_cluster_id']) or \
       result['restored_container']==source['prior_phase93_container']:
        raise ValueError('restore_reused_old_cluster_or_container')
    evidence={'schema':RECEIPT,'status':'RETRIEVED_ISOLATED_RESTORE_VERIFIED',
              'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
              'snapshot_sha256':source['snapshot_sha256'],
              'restored_cluster_id':result['restored_cluster_id'],
              'restored_container':result['restored_container'],
              'test_value_sha256':result['test_value_sha256'],
              'retrieval_evidence_sha256':P.digest(w/'phase95-retrieval-evidence.json'),**policy()}
    evidence['seal_sha256']=seal(evidence)
    if not (w/'phase95-verification-evidence.json').exists():
        P._atomic_new(w/'phase95-verification-evidence.json',evidence)
    return evidence

def readiness(export_directory,recovery_directory=None):
    export_manifest=verify_export(export_directory)
    status='COPY_VERIFIED_OFFHOST_UNPROVEN'
    recovered=False
    if recovery_directory:
        w,r,_=_retrieve_verified(recovery_directory)
        e=P.load(w/'phase95-verification-evidence.json')
        if e.get('schema')!=RECEIPT or seal(e)!=e.get('seal_sha256') or \
           e.get('status')!='RETRIEVED_ISOLATED_RESTORE_VERIFIED' or \
           e.get('snapshot_sha256')!=export_manifest['snapshot_sha256'] or \
           e.get('retrieval_evidence_sha256')!=P.digest(w/'phase95-retrieval-evidence.json'):
            raise ValueError('recovery_evidence_invalid')
        recovered=True
        status='RECOVERY_EVIDENCE_VERIFIED_OFFHOST_UNPROVEN'
    return {'status':status,'export_verified':True,'restoration_evidence_verified':recovered,
            'required_next_evidence':['independent_physical_storage_or_host','external_integrity_anchor',
                    'measured_RTO_RPO','physical_storage_loss_restore','backup_encryption_and_retention'],
            **policy()}

def rehearse():
    return {'status':'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',
            'stages':['audit_source','new_destination_export','digest_readback',
            'new_recovery_workspace','isolated_restore_only_with_ack','DR_GATES_BLOCKED'],**policy()}
