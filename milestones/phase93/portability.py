"""Phase 93: copy a VERIFIED Phase92 snapshot to a separate path, restore independently.

A second path (even on a different drive) is NOT proof of an independent off-host
backup, independent fault domain, or physical media failure recovery. Source is
read-only and the destination is never automatically cleaned. No source Docker
operations; restore uses Phase92's isolated, new single-member restore procedure.
"""
from __future__ import annotations
import datetime,hashlib,json,os,pathlib,shutil
from milestones.phase92 import restore as P

SCHEMA='prooflayer-phase93-portable-v1'
EXPECTED_VERDICT='restored_key_verified'

def policy():
    return dict(phase=93,scope='disposable_snapshot_portability_and_second_isolated_restore',
        source_cluster_modified_by_phase93=False,phase92_workspace_modified_by_phase93=False,
        off_host_independence_proven=False,physical_storage_loss_recovery_proven=False,
        independent_physical_hosts_proven=False,external_fencing_executed=False,
        promotion_authorized=False,ha='NOT_PROVEN',rpo='NOT_PROVEN',rto='NOT_PROVEN',
        production='BLOCKED',production_ready=False)

def _within(a,b):
    try:a.relative_to(b);return True
    except ValueError:return False

def _folders(source,destination):
    s=pathlib.Path(source)
    if s.is_symlink() or not s.is_dir():raise ValueError('source_workspace_missing_or_symlink')
    s=s.resolve(strict=True)
    d=pathlib.Path(destination)
    if d.exists() or d.is_symlink():raise ValueError('destination_must_not_exist')
    if not d.parent.is_dir() or d.parent.is_symlink():raise ValueError('destination_parent_missing_or_symlink')
    parent=d.parent.resolve(strict=True)
    target=parent/d.name
    if _within(target,s) or _within(s,target):raise ValueError('nested_source_and_destination_refused')
    if _within(target,pathlib.Path(__file__).resolve().parents[2]):
        # Can put export under project? Allowed, but recommend separate location.
        pass
    return s,target

def _phase92_source(s):
    snap=P.load(s/'snapshot-evidence.json')
    verdict=P.load(s/'verification-evidence.json')
    rest=P.load(s/'restore-evidence.json')
    if snap.get('schema')!=P.SCHEMA or snap.get('stage')!='snapshot':raise ValueError('invalid_phase92_snapshot_evidence')
    if verdict.get('schema')!=P.SCHEMA or verdict.get('stage')!=EXPECTED_VERDICT or verdict.get('status')!='PASS':
        raise ValueError('phase92_live_verification_required')
    if rest.get('schema')!=P.SCHEMA or rest.get('stage')!='restored_started':raise ValueError('invalid_phase92_restoration_evidence')
    for k in ('snapshot_sha256','test_value_sha256','disposable_key'):
        if verdict.get(k)!=snap.get(k):raise ValueError('source_phase92_evidence_disagrees_'+k)
    if rest.get('source_snapshot_sha256')!=snap.get('snapshot_sha256'):raise ValueError('source_restore_evidence_disagrees')
    if verdict.get('source_cluster_id')!=snap.get('source_cluster_id') or \
        verdict.get('restored_cluster_id')==snap.get('source_cluster_id'):
        raise ValueError('phase92_cluster_identity_invalid')
    path=s/'snapshot.db'
    if path.is_symlink() or not path.is_file():raise ValueError('missing_original_snapshot')
    if P.digest(path)!=snap.get('snapshot_sha256'):raise ValueError('original_snapshot_digest_mismatch')
    if path.stat().st_size!=snap.get('snapshot_size'):raise ValueError('original_snapshot_size_mismatch')
    return snap,verdict,rest

def _copy_new(source,dest):
    if dest.exists() or dest.is_symlink():raise ValueError('destination_file_exists')
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)
    with open(source,'rb') as si,os.fdopen(os.open(dest,flags,0o600),'wb') as out:
        shutil.copyfileobj(si,out,1024*1024)
        out.flush();os.fsync(out.fileno())

def _source_path_allowed(s,d):
    # Reject reusing a directory that may be source Docker lab or old restore data.
    if any(part.lower() in ('restore-root','restore-data','phase87-disposable-lab') for part in d.parts):
        raise ValueError('destination_inside_lab_or_restore_directory')

def transfer(source,destination):
    s,d=_folders(source,destination)
    _source_path_allowed(s,d)
    snap,verdict,rest=_phase92_source(s)
    d.mkdir(mode=0o700)
    # On an error, deliberately preserve a partial destination for diagnosis.
    _copy_new(s/'snapshot.db',d/'snapshot.db')
    _copy_new(s/'snapshot-evidence.json',d/'snapshot-evidence.json')
    if P.digest(d/'snapshot.db')!=snap['snapshot_sha256']:raise ValueError('transferred_snapshot_digest_mismatch')
    if P.digest(d/'snapshot-evidence.json')!=P.digest(s/'snapshot-evidence.json'):
        raise ValueError('transferred_snapshot_metadata_mismatch')
    evidence=dict(schema=SCHEMA,stage='transferred',status='TRANSFER_INTEGRITY_VERIFIED',
        snapshot_sha256=snap['snapshot_sha256'],snapshot_size=snap['snapshot_size'],
        test_value_sha256=snap['test_value_sha256'],disposable_key=snap['disposable_key'],
        source_cluster_id=snap['source_cluster_id'],
        phase92_restored_cluster_id=verdict['restored_cluster_id'],
        phase92_restored_container=verdict.get('restored_container',''),
        phase92_verification_evidence_sha256=P.digest(s/'verification-evidence.json'),
        phase92_snapshot_evidence_sha256=P.digest(s/'snapshot-evidence.json'),
        phase92_restore_evidence_sha256=P.digest(s/'restore-evidence.json'),
        destination_snapshot_evidence_sha256=P.digest(d/'snapshot-evidence.json'),
        destination_snapshot_sha256=P.digest(d/'snapshot.db'),
        source_workspace=str(s),destination_workspace=str(d),
        copied_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),**policy())
    P._atomic_new(d/'transfer-evidence.json',evidence)
    return evidence

def inspect_transfer(dest):
    d=pathlib.Path(dest)
    if d.is_symlink() or not d.is_dir():raise ValueError('destination_missing_or_symlink')
    d=d.resolve(strict=True)
    transfer=P.load(d/'transfer-evidence.json')
    snap=P.load(d/'snapshot-evidence.json')
    if transfer.get('schema')!=SCHEMA or transfer.get('stage')!='transferred':
        raise ValueError('invalid_transfer_evidence')
    if snap.get('schema')!=P.SCHEMA or snap.get('stage')!='snapshot':
        raise ValueError('invalid_snapshot_evidence')
    if str(d)!=transfer.get('destination_workspace'):raise ValueError('destination_path_mismatch')
    if pathlib.Path(transfer.get('source_workspace','')).resolve()==d:
        raise ValueError('source_equals_destination')
    if transfer.get('source_cluster_id')!=snap.get('source_cluster_id'):
        raise ValueError('source_identity_mismatch')
    if not isinstance(transfer.get('phase92_restored_cluster_id'),int) or \
       transfer['phase92_restored_cluster_id']==snap['source_cluster_id']:
        raise ValueError('invalid_prior_restored_cluster')
    for k in ('snapshot_sha256','snapshot_size','disposable_key','test_value_sha256'):
        if transfer.get(k)!=snap.get(k):raise ValueError('transferred_metadata_mismatch_'+k)
    if P.digest(d/'snapshot.db')!=snap.get('snapshot_sha256') or (d/'snapshot.db').is_symlink():
        raise ValueError('snapshot_transfer_corrupt')
    if (d/'snapshot.db').stat().st_size!=snap.get('snapshot_size'):
        raise ValueError('snapshot_transfer_size_corrupt')
    if P.digest(d/'snapshot-evidence.json')!=transfer.get('destination_snapshot_evidence_sha256'):
        raise ValueError('transferred_metadata_corrupt')
    if transfer.get('destination_snapshot_evidence_sha256')!=transfer.get('phase92_snapshot_evidence_sha256'):
        raise ValueError('source_and_destination_metadata_differ')
    if transfer.get('destination_snapshot_sha256')!=transfer.get('snapshot_sha256'):
        raise ValueError('snapshot_digest_evidence_differ')
    return transfer

def restore_new(dest):
    evidence=inspect_transfer(dest)
    d=pathlib.Path(dest).resolve()
    if (d/'restore-evidence.json').exists() or (d/'restore-root').exists():
        raise ValueError('already_restored_do_not_reuse_destination')
    result=P.restore(d)
    if result.get('source_snapshot_sha256')!=evidence['snapshot_sha256']:
        raise ValueError('restore_snapshot_source_mismatch')
    return result

def verify_new(dest):
    transfer=inspect_transfer(dest)
    verdict=P.verify_live(dest)
    if verdict['snapshot_sha256']!=transfer['snapshot_sha256'] or \
       verdict['test_value_sha256']!=transfer['test_value_sha256'] or \
       verdict['disposable_key']!=transfer['disposable_key']:
        raise ValueError('restored_verdict_does_not_match_transfer')
    original=P.load(pathlib.Path(dest)/'snapshot-evidence.json')
    if verdict['restored_cluster_id']==original['source_cluster_id']:
        raise ValueError('restored_cluster_not_independent')
    if verdict['restored_cluster_id']==transfer['phase92_restored_cluster_id']:
        raise ValueError('new_restore_cluster_matches_old_restore')
    if verdict['restored_container']==transfer['phase92_restored_container']:
        raise ValueError('new_restore_container_matches_old_restore')
    # Optional but important: new Phase93 restoration must NOT point at the old Phase92 restored cluster.
    result={'schema':SCHEMA,'stage':'second_restore_verified','status':'PASS',
            'snapshot_sha256':transfer['snapshot_sha256'],
            'test_value_sha256':verdict['test_value_sha256'],
            'source_cluster_id':verdict['source_cluster_id'],
            'new_restored_cluster_id':verdict['restored_cluster_id'],
            'new_restored_container':verdict['restored_container'],
            'verification_evidence_sha256':P.digest(pathlib.Path(dest)/'verification-evidence.json'),
            'verified_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),**policy()}
    p=pathlib.Path(dest)/'phase93-verification-evidence.json'
    if not p.exists():P._atomic_new(p,result)
    return result

def dry_run():
    return {'status':'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',
            'stages':['validate_existing_phase92_evidence','copy_snapshot_to_new_directory_exclusive',
                      'compare_sha256','restore_second_isolated_container',
                      'verify_retained_key_and_distinct_cluster'],
            'automatic_cleanup':False,'writes_to_source_cluster':False,**policy()}
