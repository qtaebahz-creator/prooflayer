"""Phase108: authenticated encrypted-package -> disposable etcd restore.

No external host provenance can be established from this workflow. Plaintext
snapshot is written only to a fresh, operator-approved recovery workspace;
that workspace MUST be on encrypted restricted storage. Nothing is cleaned
up automatically, for safety and auditability. No source cluster operations.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import time
from milestones.phase107 import encrypted_backup as E
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase96 import offhost_evidence as M

SCHEMA='prooflayer-phase108-encrypted-disposable-recovery-v1'
STATUS='ENCRYPTED_PACKAGE_AUTHENTICATED_AND_DISPOSABLE_ETCD_RESTORE_VERIFIED'


def policy():
    return {'phase':108,'independent_physical_host':'NOT_PROVEN',
        'host_identity':'NOT_ATTESTED','encrypted_package_verified':True,
        'destination_volume_encryption':'NOT_PROVEN',
        'production_rto':'NOT_PROVEN','production_rpo':'NOT_PROVEN',
        'production':'BLOCKED','dr_ready':False,'automatic_cleanup':False,
        'source_cluster_modified':False,'rto_measurement_production':False}


def inspect(package,pin,passphrase):
    return E.verify(package,pin,passphrase)


def _validate_recovered_metadata(workspace,manifest):
    w=pathlib.Path(workspace)
    original=P.load(E._safe_file(w/'phase96-media-manifest.json'))
    snap=P.load(E._safe_file(w/'snapshot-evidence.json'))
    if original.get('schema')!=M.SCHEMA or original.get('seal_sha256')!=O.seal(original):
        raise ValueError('original_media_manifest_invalid')
    if snap.get('schema')!=P.SCHEMA or snap.get('stage')!='snapshot':
        raise ValueError('snapshot_evidence_invalid')
    expected={'snapshot_sha256':manifest['source_media_snapshot_sha256'],
        'snapshot_evidence_sha256':manifest['files']['snapshot-evidence.json']['source_sha256']}
    if (P.digest(w/'snapshot.db')!=expected['snapshot_sha256'] or
        P.digest(w/'snapshot-evidence.json')!=expected['snapshot_evidence_sha256'] or
        original.get('snapshot_sha256')!=expected['snapshot_sha256'] or
        original.get('snapshot_evidence_sha256')!=expected['snapshot_evidence_sha256'] or
        snap.get('snapshot_sha256')!=expected['snapshot_sha256'] or
        snap.get('source_cluster_id')!=original.get('source_cluster_id') or
        snap.get('test_value_sha256')!=original.get('test_value_sha256') or
        not isinstance(snap.get('disposable_key'),str) or not snap['disposable_key']):
        raise ValueError('restored_plaintext_context_mismatch')
    # The original media_path may point to G: on another machine; never rewrite
    # the signed original media manifest to claim that it describes this host.
    return original,snap


def exercise(package,pin,passphrase,workspace,observer_label):
    if not isinstance(observer_label,str) or not 3<=len(observer_label.strip())<=100:
        raise ValueError('observer_label_required')
    source=E._dir(package)
    destination=M._fresh(workspace,[source])
    _,m,_=E._manifest(source,pin)
    E.verify(source,pin,passphrase)  # all files authenticated before writing any plaintext
    started=dt.datetime.now(dt.timezone.utc).isoformat()
    t0=time.perf_counter_ns()
    destination.mkdir(mode=0o700)
    # Recover in a separate subdirectory; Phase92 expects snapshot.db and
    # snapshot-evidence.json at the top-level of its disposable workspace.
    plain=destination/'authenticated-plaintext'
    E.recover(source,pin,passphrase,plain)
    original,snapshot=_validate_recovered_metadata(plain,m)
    for name in ('snapshot.db','snapshot-evidence.json'):
        O._exclusive_copy(plain/name,destination/name)
        if P.digest(destination/name)!=m['files'][name]['source_sha256']:
            raise ValueError('copied_plaintext_changed')
    t_restore=time.perf_counter_ns()
    restored=P.restore(destination)
    if restored.get('stage')!='restored_started':raise ValueError('disposable_restore_failed')
    checked=P.verify_live(destination)
    elapsed_restore=(time.perf_counter_ns()-t_restore)/1e9
    elapsed_total=(time.perf_counter_ns()-t0)/1e9
    if (checked.get('status')!='PASS' or
        checked.get('snapshot_sha256')!=m['source_media_snapshot_sha256'] or
        checked.get('test_value_sha256')!=original['test_value_sha256'] or
        checked.get('source_cluster_id')!=original['source_cluster_id'] or
        checked.get('restored_cluster_id') in (
            original['source_cluster_id'],original.get('prior_phase92_cluster_id'),original.get('prior_phase93_cluster_id'))):
        raise ValueError('restored_value_or_cluster_untrusted')
    # Revalidate the encrypted source and the independently-pinned manifest.
    # This is an in-process readback, not independent remote attestation.
    E.verify(source,pin,passphrase)
    report={'schema':SCHEMA,'status':STATUS,**policy(),
        'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'started_utc':started,'operator_host_label':observer_label.strip(),
        'encrypted_manifest_sha256':pin,
        'source_snapshot_sha256':m['source_media_snapshot_sha256'],
        'source_evidence_sha256':m['files']['snapshot-evidence.json']['source_sha256'],
        'original_media_manifest_sha256':m['files']['phase96-media-manifest.json']['source_sha256'],
        'decryption_receipt_sha256':P.digest(plain/'phase107-decryption-receipt.json'),
        'restore_evidence_sha256':P.digest(destination/'restore-evidence.json'),
        'verification_evidence_sha256':P.digest(destination/'verification-evidence.json'),
        'source_cluster_id':original['source_cluster_id'],
        'restored_cluster_id':checked['restored_cluster_id'],
        'test_value_sha256':checked['test_value_sha256'],
        'restored_container':checked['restored_container'],
        'restore_to_verified_key_seconds':round(elapsed_restore,6),
        'decrypt_restore_verify_scoped_seconds':round(elapsed_total,6),
        'plaintext_workspace_sensitive':True,
        'original_media_manifest_path_not_rewritten':True,
        'notice':'Local disposable etcd recovery; does not prove physical host independence, disk encryption, production RTO/RPO or disaster readiness.'}
    report['seal_sha256']=O.seal(report)
    P._atomic_new(destination/'phase108-encrypted-recovery-evidence.json',report)
    return report


def verify_report(package,pin,workspace):
    package=E._dir(package)
    _,manifest,_=E._manifest(package,pin)  # hashes ciphertext; no passphrase, no Docker
    w=M._path(workspace)
    r=P.load(E._safe_file(w/'phase108-encrypted-recovery-evidence.json'))
    if r.get('schema')!=SCHEMA or r.get('status')!=STATUS or r.get('seal_sha256')!=O.seal(r):
        raise ValueError('phase108_report_invalid_or_tampered')
    expected={'encrypted_manifest_sha256':pin,
        'source_snapshot_sha256':manifest['source_media_snapshot_sha256'],
        'source_evidence_sha256':manifest['files']['snapshot-evidence.json']['source_sha256'],
        'original_media_manifest_sha256':manifest['files']['phase96-media-manifest.json']['source_sha256'],
        'decryption_receipt_sha256':P.digest(E._safe_file(w/'authenticated-plaintext'/'phase107-decryption-receipt.json')),
        'restore_evidence_sha256':P.digest(E._safe_file(w/'restore-evidence.json')),
        'verification_evidence_sha256':P.digest(E._safe_file(w/'verification-evidence.json')),
        'production':'BLOCKED','dr_ready':False,
        'independent_physical_host':'NOT_PROVEN',
        'rto_measurement_production':False,'plaintext_workspace_sensitive':True,
        'original_media_manifest_path_not_rewritten':True,
        'source_cluster_modified':False}
    if any(r.get(k)!=v for k,v in expected.items()):raise ValueError('phase108_evidence_context_changed')
    for name in E.FILES:
        if P.digest(E._safe_file(w/'authenticated-plaintext'/name))!=manifest['files'][name]['source_sha256']:
            raise ValueError('recovered_plaintext_modified')
    if P.digest(E._safe_file(w/'snapshot.db'))!=manifest['source_media_snapshot_sha256']:
        raise ValueError('working_snapshot_modified')
    if P.digest(E._safe_file(w/'snapshot-evidence.json'))!=manifest['files']['snapshot-evidence.json']['source_sha256']:
        raise ValueError('working_snapshot_evidence_modified')
    original,snapshot=_validate_recovered_metadata(w/'authenticated-plaintext',manifest)
    restore=P.load(w/'restore-evidence.json')
    check=P.load(w/'verification-evidence.json')
    if (restore.get('schema')!=P.SCHEMA or restore.get('stage')!='restored_started' or
        restore.get('source_snapshot_sha256')!=r['source_snapshot_sha256'] or
        check.get('schema')!=P.SCHEMA or check.get('stage')!='restored_key_verified' or
        check.get('status')!='PASS' or check.get('snapshot_sha256')!=r['source_snapshot_sha256'] or
        check.get('source_cluster_id')!=r['source_cluster_id'] or
        check.get('restored_cluster_id')!=r['restored_cluster_id'] or
        check.get('restored_container')!=r['restored_container'] or
        check.get('test_value_sha256')!=r['test_value_sha256'] or
        check.get('restored_cluster_id') in (
            original['source_cluster_id'],original.get('prior_phase92_cluster_id'),original.get('prior_phase93_cluster_id'))):
        raise ValueError('phase108_restore_verification_inconsistent')
    for field in ('restore_to_verified_key_seconds','decrypt_restore_verify_scoped_seconds'):
        v=r.get(field)
        if isinstance(v,bool) or not isinstance(v,(float,int)) or not 0<=v<86400:
            raise ValueError('invalid_scoped_timing')
    if r['decrypt_restore_verify_scoped_seconds']<r['restore_to_verified_key_seconds']:
        raise ValueError('invalid_timing_order')
    receipt=P.load(w/'authenticated-plaintext'/'phase107-decryption-receipt.json')
    if (receipt.get('schema')!='prooflayer-phase107-decryption-receipt-v1' or
        receipt.get('encrypted_package_manifest_sha256')!=pin or
        receipt.get('snapshot_sha256')!=r['source_snapshot_sha256']):
        raise ValueError('decryption_receipt_inconsistent')
    return {'status':'PHASE108_OFFLINE_ENCRYPTED_RECOVERY_EVIDENCE_REVERIFIED',
        'restore_to_verified_key_seconds':r['restore_to_verified_key_seconds'],
        'independent_physical_host':'NOT_PROVEN','production':'BLOCKED','dr_ready':False}
