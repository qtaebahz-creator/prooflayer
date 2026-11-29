"""Phase101 disposable portable-media recovery measurement, fail-closed.

A *real* Docker-based etcd restore can run on a second host, but claimed
host identity, off-host independence, encrypted media, and production RTO/RPO
are NOT independently proven. Source snapshot is never modified; no cleanup.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import time
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase96 import offhost_evidence as M
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase100 import evidence as V

SCHEMA='prooflayer-phase101-recovery-timing-v1'
STATUS='DISPOSABLE_RESTORE_AND_TEST_KEY_TIMED_LOCAL_EVIDENCE'

def _utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def policy():
    return {'phase':101,'status':'OFFLINE_POLICY_PASS_NO_DOCKER','production':'BLOCKED',
      'dr_ready':False,'independent_host':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
      'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','storage_independence':'NOT_PROVEN',
      'encryption_at_rest':'NOT_PROVEN','automatic_cleanup':False}

def inspect(media,request,trusted_request_sha256):
    if not isinstance(trusted_request_sha256,str) or not A.HEX.fullmatch(trusted_request_sha256):
        raise ValueError('trusted_request_digest_required')
    if P.digest(C._file(request))!=trusted_request_sha256:
        raise ValueError('request_digest_not_trusted')
    result=V.inspect(media,request)
    if result['status']!='PORTABLE_REQUEST_SNAPSHOT_SHA256_VERIFIED_NO_HOST_CLAIM':
        raise ValueError('source_not_verified')
    return result

def exercise(media,request,trusted_request_sha256,workspace,observer_label):
    """Copies portable bytes, restores to a new isolated Docker lab, times KV read.

    Only a new disposable single-node etcd environment is used, not the
    original host/production cluster. No automatic cleanup on exceptions.
    """
    inspect(media,request,trusted_request_sha256)
    if not isinstance(observer_label,str) or not 3<=len(observer_label.strip())<=100:
        raise ValueError('observer_label_required')
    source,m=C.portable_verify(media)
    target=M._fresh(workspace,[source])
    # Refuse workspace overlapping request, and refuse request inside target.
    request_file=C._file(request).resolve()
    if request_file==target or request_file in target.parents or target in request_file.parents:
        raise ValueError('workspace_overlaps_request')
    target.mkdir(mode=0o700)
    for name in ('snapshot.db','snapshot-evidence.json'):
        M._copy(M._safe_file(source,name),target/name)
    if P.digest(target/'snapshot.db')!=m['snapshot_sha256']:
        raise ValueError('copied_snapshot_changed')
    if P.digest(target/'snapshot-evidence.json')!=m['snapshot_evidence_sha256']:
        raise ValueError('copied_metadata_changed')
    # This is operational elapsed time (restore + KV verification) only.
    started_utc=_utc()
    t0=time.perf_counter_ns()
    restored=P.restore(target)
    if restored.get('stage')!='restored_started':
        raise ValueError('restore_not_started')
    verified=P.verify_live(target)
    elapsed_s=(time.perf_counter_ns()-t0)/1_000_000_000
    if (verified.get('status')!='PASS' or
        verified.get('snapshot_sha256')!=m['snapshot_sha256'] or
        verified.get('test_value_sha256')!=m['test_value_sha256'] or
        verified.get('restored_cluster_id') in (m['source_cluster_id'],m['prior_phase92_cluster_id'],m['prior_phase93_cluster_id'])):
        raise ValueError('restored_key_or_cluster_identity_invalid')
    # Re-check source bytes after the operational exercise; a report must not
    # claim source preservation when media readback has changed.
    if (P.digest(source/'snapshot.db')!=m['snapshot_sha256'] or
        P.digest(source/'snapshot-evidence.json')!=m['snapshot_evidence_sha256']):
        raise ValueError('source_changed_during_exercise')
    report={'schema':SCHEMA,'status':STATUS,'phase':101,
        'started_utc':started_utc,'verified_utc':_utc(),
        'disposable_restore_to_verified_kv_seconds':round(elapsed_s,6),
        'timing_scope':'local_python_monotonic_elapsed_restore_and_kv_verification_only',
        'timing_is_production_rto':False,'rpo_measured':False,
        'host_observer_operator_supplied':observer_label.strip(),
        'host_identity_independently_attested':False,
        'request_sha256':trusted_request_sha256,
        'media_manifest_sha256':P.digest(source/'phase96-media-manifest.json'),
        'snapshot_sha256':m['snapshot_sha256'],
        'snapshot_evidence_sha256':m['snapshot_evidence_sha256'],
        'source_cluster_id':m['source_cluster_id'],
        'restored_cluster_id':verified['restored_cluster_id'],
        'restored_container':verified['restored_container'],
        'test_value_sha256':m['test_value_sha256'],
        'restore_evidence_sha256':P.digest(target/'restore-evidence.json'),
        'verification_evidence_sha256':P.digest(target/'verification-evidence.json'),
        'source_snapshot_modified':False,'source_docker_touched_by_phase101':False,
        'production':'BLOCKED','dr_ready':False,'independent_host':'NOT_PROVEN',
        'storage_independence':'NOT_PROVEN','encryption_at_rest':'NOT_PROVEN',
        'physical_host_loss_recovery':'NOT_PROVEN',
        'rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
        'notice':'Timing is NOT production RTO; no source last-commit or acceptable loss window for RPO. Host and fault domain are operator supplied, not attested.'}
    report['seal_sha256']=O.seal(report)
    P._atomic_new(target/'phase101-recovery-evidence.json',report)
    return report

def verify_report(workspace,request,trusted_request_sha256,media=None):
    w=M._path(workspace)
    if not isinstance(trusted_request_sha256,str) or not A.HEX.fullmatch(trusted_request_sha256):
        raise ValueError('trusted_request_digest_required')
    if P.digest(C._file(request))!=trusted_request_sha256:
        raise ValueError('request_digest_not_trusted')
    q=V._request(request)
    r=P.load(M._safe_file(w,'phase101-recovery-evidence.json'))
    if r.get('schema')!=SCHEMA or r.get('status')!=STATUS or r.get('seal_sha256')!=O.seal(r):
        raise ValueError('phase101_report_changed')
    expected={'request_sha256':trusted_request_sha256,'snapshot_sha256':q['snapshot_sha256'],
        'media_manifest_sha256':q['source_media_manifest_sha256'],
        'snapshot_evidence_sha256':P.digest(M._safe_file(w,'snapshot-evidence.json')),
        'restore_evidence_sha256':P.digest(M._safe_file(w,'restore-evidence.json')),
        'verification_evidence_sha256':P.digest(M._safe_file(w,'verification-evidence.json')),
        'production':'BLOCKED','dr_ready':False,'independent_host':'NOT_PROVEN',
        'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','rpo_measured':False,
        'timing_is_production_rto':False,'host_identity_independently_attested':False,
        'source_snapshot_modified':False,'source_docker_touched_by_phase101':False}
    if any(r.get(k)!=v for k,v in expected.items()):raise ValueError('phase101_evidence_changed')
    if P.digest(M._safe_file(w,'snapshot.db'))!=q['snapshot_sha256']:
        raise ValueError('restored_snapshot_changed')
    meta=P.load(w/'snapshot-evidence.json')
    restored=P.load(w/'restore-evidence.json')
    verified=P.load(w/'verification-evidence.json')
    if (meta.get('schema')!=P.SCHEMA or meta.get('snapshot_sha256')!=q['snapshot_sha256'] or
        restored.get('schema')!=P.SCHEMA or restored.get('stage')!='restored_started' or
        restored.get('source_snapshot_sha256')!=q['snapshot_sha256'] or
        verified.get('schema')!=P.SCHEMA or verified.get('stage')!='restored_key_verified' or
        verified.get('status')!='PASS' or verified.get('snapshot_sha256')!=q['snapshot_sha256'] or
        verified.get('test_value_sha256')!=r.get('test_value_sha256') or
        verified.get('restored_cluster_id')!=r.get('restored_cluster_id') or
        verified.get('restored_container')!=r.get('restored_container') or
        meta.get('test_value_sha256')!=r.get('test_value_sha256') or
        meta.get('source_cluster_id')!=r.get('source_cluster_id') or
        verified.get('restored_cluster_id')==meta.get('source_cluster_id')):
        raise ValueError('phase101_restore_evidence_inconsistent')
    elapsed=r.get('disposable_restore_to_verified_kv_seconds')
    if isinstance(elapsed,bool) or not isinstance(elapsed,(int,float)) or not 0<=elapsed<86400:
        raise ValueError('elapsed_invalid')
    if media is not None:
        inspect(media,request,trusted_request_sha256)
        source,_=C.portable_verify(media)
        if P.digest(source/'phase96-media-manifest.json')!=r['media_manifest_sha256']:
            raise ValueError('media_manifest_changed')
    return {'status':'PHASE101_OFFLINE_EVIDENCE_REVERIFIED_NOT_HOST_ATTESTED',
        'measured_local_elapsed_seconds':elapsed,'rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
        'independent_host':'NOT_PROVEN','production':'BLOCKED'}
