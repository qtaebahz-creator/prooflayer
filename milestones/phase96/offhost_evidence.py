"""Phase96: operator-controlled independent-media snapshot transport and readback.

NOT proof of physical off-host independence; a drive letter, USB bus, or an
operator declaration is not independently authenticated. Source is read-only.
No Docker contact except for explicit isolated restore + verify-live commands.
No removal, overwrite, pruning, encryption or automatic ejection occurs.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import os
import pathlib
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O

SCHEMA='prooflayer-phase96-media-v1'
RECEIPT='prooflayer-phase96-retrieval-v1'
VERDICT='prooflayer-phase96-verified-restore-v1'

def policy():
    return {'phase':96,'scope':'operator_selected_storage_snapshot_transport_isolated_restore',
      'storage_independence':'NOT_PROVEN','off_host':'NOT_PROVEN',
      'operator_claim_not_independent_attestation':True,
      'physical_storage_loss_recovery':'NOT_PROVEN','ha':'NOT_PROVEN',
      'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','dr_ready':False,
      'production':'BLOCKED','production_ready':False,
      'source_cluster_modified':False,'prior_restores_modified':False,
      'external_fencing_executed':False,'automatic_cleanup':False,'encryption_supplied_by_tool':False}

def _path(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_dir():raise ValueError('workspace_missing_or_symlink')
    return p.resolve(strict=True)

def _fresh(path,existing):
    p=pathlib.Path(path)
    if p.is_symlink() or p.exists():raise ValueError('target_must_be_new')
    if not p.parent.is_dir() or p.parent.is_symlink():raise ValueError('target_parent_invalid')
    p=p.resolve(strict=False)
    for forbidden in existing:
        root=pathlib.Path(forbidden).resolve(strict=True)
        if root==p or root in p.parents or p in root.parents:
            raise ValueError('target_overlaps_protected_workspace')
    if any(part.lower() in ('restore-root','restore-data','phase87-disposable-lab') for part in p.parts):
        raise ValueError('target_in_live_lab_or_restore_data')
    return p

def _safe_file(directory,name):
    p=directory/name
    if p.is_symlink() or not p.is_file():raise ValueError('snapshot_or_evidence_missing_or_symlink')
    return p

def _copy(src,dest):
    O._exclusive_copy(src,dest)
    if P.digest(src)!=P.digest(dest):raise ValueError('copied_bytes_digest_mismatch')

def _seal(record):
    return O.seal(record)

def stage(source_export,media_directory,media_description):
    """Copies *verified* Phase95 export; operator has chosen the media path."""
    if not isinstance(media_description,str) or not 3<=len(media_description.strip())<=120:
        raise ValueError('media_description_required')
    src=_path(source_export)
    export=O.verify_export(src)
    dst=_fresh(media_directory,[src])
    dst.mkdir(mode=0o700)
    for name in ('snapshot.db','snapshot-evidence.json'):
        _copy(_safe_file(src,name),dst/name)
    report={'schema':SCHEMA,'status':'MEDIA_COPY_VERIFIED_IN_THIS_SESSION',
        'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'source_export_path':str(src),'media_path':str(dst),
        'media_description_operator_supplied':media_description.strip(),
        'media_description_verified':False,'media_disconnection_proven':False,
        'snapshot_sha256':export['snapshot_sha256'],
        'snapshot_evidence_sha256':P.digest(dst/'snapshot-evidence.json'),
        'snapshot_size':(dst/'snapshot.db').stat().st_size,
        'source_export_manifest_sha256':P.digest(src/'phase95-export-manifest.json'),
        'source_cluster_id':export['source_cluster_id'],
        'prior_phase92_cluster_id':export['prior_phase92_cluster_id'],
        'prior_phase93_cluster_id':export['prior_phase93_cluster_id'],
        'test_value_sha256':export['test_value_sha256'],**policy()}
    report['seal_sha256']=_seal(report)
    P._atomic_new(dst/'phase96-media-manifest.json',report)
    return report

def verify_media(media_directory,require_source=False):
    d=_path(media_directory)
    m=P.load(_safe_file(d,'phase96-media-manifest.json'))
    if m.get('schema')!=SCHEMA or m.get('seal_sha256')!=_seal(m) or \
       m.get('status')!='MEDIA_COPY_VERIFIED_IN_THIS_SESSION' or m.get('off_host')!='NOT_PROVEN' or \
       m.get('production')!='BLOCKED' or str(d)!=m.get('media_path'):
        raise ValueError('media_manifest_invalid_or_changed')
    if P.digest(_safe_file(d,'snapshot.db'))!=m['snapshot_sha256'] or \
       P.digest(_safe_file(d,'snapshot-evidence.json'))!=m['snapshot_evidence_sha256'] or \
       (d/'snapshot.db').stat().st_size!=m['snapshot_size']:
        raise ValueError('media_data_digest_mismatch')
    data=P.load(d/'snapshot-evidence.json')
    if data.get('schema')!=P.SCHEMA or data.get('stage')!='snapshot' or \
       data.get('snapshot_sha256')!=m['snapshot_sha256'] or \
       data.get('source_cluster_id')!=m['source_cluster_id'] or \
       data.get('test_value_sha256')!=m['test_value_sha256']:
        raise ValueError('media_snapshot_metadata_disagrees')
    if require_source:
        original=O.verify_export(m['source_export_path'])
        if original['snapshot_sha256']!=m['snapshot_sha256'] or \
           P.digest(pathlib.Path(m['source_export_path'])/'phase95-export-manifest.json')!=m['source_export_manifest_sha256']:
            raise ValueError('original_export_changed')
    return m

def retrieve(media_directory,recovery_workspace):
    source=verify_media(media_directory)  # source may be offline/disconnected
    media=_path(media_directory)
    target=_fresh(recovery_workspace,[media])
    target.mkdir(mode=0o700)
    for name in ('snapshot.db','snapshot-evidence.json'):
        _copy(_safe_file(media,name),target/name)
    receipt={'schema':RECEIPT,'status':'MEDIA_SNAPSHOT_RETRIEVED_SHA256_VERIFIED',
        'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'media_path':str(media),'recovery_path':str(target),
        'media_manifest_sha256':P.digest(media/'phase96-media-manifest.json'),
        'snapshot_sha256':source['snapshot_sha256'],
        'snapshot_evidence_sha256':source['snapshot_evidence_sha256'],
        'test_value_sha256':source['test_value_sha256'],
        'prior_phase92_cluster_id':source['prior_phase92_cluster_id'],
        'prior_phase93_cluster_id':source['prior_phase93_cluster_id'],**policy()}
    receipt['seal_sha256']=_seal(receipt)
    P._atomic_new(target/'phase96-retrieval-evidence.json',receipt)
    return receipt

def _verified_recovery(recovery_workspace):
    w=_path(recovery_workspace)
    r=P.load(_safe_file(w,'phase96-retrieval-evidence.json'))
    if r.get('schema')!=RECEIPT or r.get('seal_sha256')!=_seal(r) or \
       r.get('status')!='MEDIA_SNAPSHOT_RETRIEVED_SHA256_VERIFIED' or \
       str(w)!=r.get('recovery_path'):
        raise ValueError('invalid_retrieval_evidence')
    # The source media may be disconnected after an authenticated retrieval.
    # Recovery is verified against the SHA-256 digests sealed in the receipt;
    # when available, also re-check the removable media in place.
    for name,want in (('snapshot.db',r['snapshot_sha256']),
                      ('snapshot-evidence.json',r['snapshot_evidence_sha256'])):
        if P.digest(_safe_file(w,name))!=want:
            raise ValueError('retrieved_bytes_changed')
    metadata=P.load(w/'snapshot-evidence.json')
    if metadata.get('schema')!=P.SCHEMA or metadata.get('stage')!='snapshot' or \
       metadata.get('snapshot_sha256')!=r['snapshot_sha256'] or \
       metadata.get('test_value_sha256')!=r['test_value_sha256']:
        raise ValueError('retrieved_metadata_invalid')
    media_path=pathlib.Path(r['media_path'])
    if media_path.exists():
        media=verify_media(media_path)
        if P.digest(media_path/'phase96-media-manifest.json')!=r['media_manifest_sha256']:
            raise ValueError('media_manifest_changed')
        if media['snapshot_sha256']!=r['snapshot_sha256'] or \
           media['test_value_sha256']!=r['test_value_sha256']:
            raise ValueError('retrieval_source_disagrees')
    else:
        # Do not claim the media is independently verified during this call.
        media={'snapshot_sha256':r['snapshot_sha256'],
               'test_value_sha256':r['test_value_sha256'],
               'source_cluster_id':metadata['source_cluster_id'],
               'prior_phase92_cluster_id':r['prior_phase92_cluster_id'],
               'prior_phase93_cluster_id':r['prior_phase93_cluster_id']}
    return w,r,media

def restore(recovery_workspace):
    w,_,_=_verified_recovery(recovery_workspace)
    return P.restore(w)

def verify_live(recovery_workspace):
    w,r,media=_verified_recovery(recovery_workspace)
    result=P.verify_live(w)
    if result['snapshot_sha256']!=media['snapshot_sha256'] or \
       result['test_value_sha256']!=media['test_value_sha256'] or \
       result['restored_cluster_id'] in (media['source_cluster_id'],
            media['prior_phase92_cluster_id'],media['prior_phase93_cluster_id']):
        raise ValueError('restore_not_independent_or_wrong_kv')
    verdict={'schema':VERDICT,'status':'ISOLATED_MEDIA_RESTORE_KEY_VERIFIED_LIVE',
      'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
      'restored_cluster_id':result['restored_cluster_id'],
      'restored_container':result['restored_container'],
      'snapshot_sha256':media['snapshot_sha256'],
      'test_value_sha256':result['test_value_sha256'],
      'retrieval_sha256':P.digest(w/'phase96-retrieval-evidence.json'),**policy()}
    verdict['seal_sha256']=_seal(verdict)
    P._atomic_new(w/'phase96-verification-evidence.json',verdict)
    return verdict

def readiness(media_directory,recovery_workspace=None):
    source=verify_media(media_directory)
    recovered=False
    if recovery_workspace is not None:
        w,r,media=_verified_recovery(recovery_workspace)
        v=P.load(_safe_file(w,'phase96-verification-evidence.json'))
        if v.get('schema')!=VERDICT or v.get('seal_sha256')!=_seal(v) or \
           v.get('status')!='ISOLATED_MEDIA_RESTORE_KEY_VERIFIED_LIVE' or \
           v.get('snapshot_sha256')!=source['snapshot_sha256'] or \
           v.get('retrieval_sha256')!=P.digest(w/'phase96-retrieval-evidence.json') or \
           v.get('test_value_sha256')!=source['test_value_sha256']:
            raise ValueError('restore_verdict_invalid')
        recovered=True
    return {'status':'MEDIA_RECOVERY_EVIDENCE_VERIFIED_OFFHOST_NOT_PROVEN' if recovered else 'MEDIA_COPY_VERIFIED_OFFHOST_NOT_PROVEN',
      'media_description_operator_supplied':source['media_description_operator_supplied'],
      'media_provenance':'OPERATOR_DESCRIPTION_ONLY',
      'restore_evidence_verified':recovered,
      'required_evidence':['independently_verified_physical_fault_domain',
        'protected_or_encrypted_at_rest','offline_or_immutable_copy_proof',
        'disaster_simulation_after_storage_loss','measured_RTO_RPO',
        'externally_signed_evidence'],**policy()}

def rehearse():
    return {'status':'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',
      'stages':['phase95_source_verified','operator_selected_new_media_folder',
         'copy_and_sha256_readback','independent_retrieval_workspace',
         'optional_isolated_docker_restore','no_offhost_claim'],**policy()}
