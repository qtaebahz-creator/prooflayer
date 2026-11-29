"""Offline, read-only custody challenge/receipt validation for a Phase96 snapshot.

Snapshot bytes never get emitted to reports, copied, uploaded, deleted, encrypted
or modified by Phase97. A receipt and its SHA256 self-seal are NOT a digital
signature, independent witness, or physical fault-domain proof.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import secrets
import re
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase96 import offhost_evidence as M

CHALLENGE='prooflayer-phase97-challenge-v1'
RECEIPT='prooflayer-phase97-custody-receipt-v1'
AUDIT='prooflayer-phase97-custody-audit-v1'
HEX=re.compile(r'^[0-9a-f]{64}$')

def policy():
    return {'phase':97,'off_host':'NOT_PROVEN','storage_independence':'NOT_PROVEN',
        'independent_attestation':'NOT_PROVEN','encryption_at_rest':'NOT_PROVEN',
        'physical_host_loss_recovery':'NOT_PROVEN','dr_ready':False,
        'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
        'production':'BLOCKED','production_ready':False,
        'witness_assertions_independently_verified':False,
        'signature_provided':False,'external_fencing_executed':False,
        'source_cluster_modified':False,'snapshot_modified':False,
        'deletion_performed':False,'docker_called':False}

def _file(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError('file_missing_or_symlink')
    return p.resolve(strict=True)

def _new(path,protected):
    p=pathlib.Path(path)
    if p.is_symlink() or p.exists():raise ValueError('output_must_be_new')
    if not p.parent.is_dir() or p.parent.is_symlink():raise ValueError('output_parent_invalid')
    q=p.resolve(strict=False)
    for root in protected:
        r=pathlib.Path(root).resolve(strict=True)
        if q==r or q in r.parents or r in q.parents:
            raise ValueError('output_overlaps_protected_media')
    return q

def portable_verify(media):
    """Read exact Phase96 bytes; don't require original Windows drive/path.

    Accepts media relocated to a new host or drive. Local self-hash checks do
    NOT provide provenance or independent verification of original digests.
    """
    d=M._path(media)
    mf=P.load(M._safe_file(d,'phase96-media-manifest.json'))
    if mf.get('schema')!=M.SCHEMA or mf.get('status')!='MEDIA_COPY_VERIFIED_IN_THIS_SESSION' or \
        mf.get('seal_sha256')!=O.seal(mf) or mf.get('production')!='BLOCKED' or mf.get('off_host')!='NOT_PROVEN':
        raise ValueError('phase96_manifest_invalid')
    for k in ('snapshot_sha256','snapshot_evidence_sha256','source_export_manifest_sha256'):
        if not isinstance(mf.get(k),str) or not HEX.fullmatch(mf[k]):raise ValueError('missing_digest')
    if not isinstance(mf.get('snapshot_size'),int) or mf['snapshot_size']<=0:
        raise ValueError('snapshot_size_invalid')
    if P.digest(M._safe_file(d,'snapshot.db'))!=mf['snapshot_sha256'] or \
       (d/'snapshot.db').stat().st_size!=mf['snapshot_size'] or \
       P.digest(M._safe_file(d,'snapshot-evidence.json'))!=mf['snapshot_evidence_sha256']:
        raise ValueError('snapshot_or_metadata_digest_mismatch')
    meta=P.load(d/'snapshot-evidence.json')
    if meta.get('schema')!=P.SCHEMA or meta.get('stage')!='snapshot' or \
       meta.get('snapshot_sha256')!=mf['snapshot_sha256'] or \
       meta.get('source_cluster_id')!=mf.get('source_cluster_id') or \
       meta.get('test_value_sha256')!=mf.get('test_value_sha256'):
        raise ValueError('snapshot_metadata_disagreement')
    return d,mf

def prepare(media, output):
    d,m=portable_verify(media)
    target=_new(output,[d])
    data={'schema':CHALLENGE,'status':'CUSTODY_CHALLENGE_CREATED',
          'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
          'challenge_nonce':secrets.token_hex(32),
          'source_manifest_sha256':P.digest(d/'phase96-media-manifest.json'),
          'snapshot_sha256':m['snapshot_sha256'],
          'snapshot_evidence_sha256':m['snapshot_evidence_sha256'],
          'snapshot_size':m['snapshot_size'],
          'source_cluster_id':m['source_cluster_id'],
          'test_value_sha256':m['test_value_sha256'],**policy()}
    data['seal_sha256']=O.seal(data)
    P._atomic_new(target,data)
    return data

def _challenge(challenge):
    c=P.load(_file(challenge))
    if c.get('schema')!=CHALLENGE or c.get('status')!='CUSTODY_CHALLENGE_CREATED' or \
       c.get('seal_sha256')!=O.seal(c) or c.get('production')!='BLOCKED' or \
       not isinstance(c.get('challenge_nonce'),str) or not HEX.fullmatch(c['challenge_nonce']):
        raise ValueError('challenge_invalid_or_changed')
    for k in ('source_manifest_sha256','snapshot_sha256','snapshot_evidence_sha256'):
        if not isinstance(c.get(k),str) or not HEX.fullmatch(c[k]):raise ValueError('challenge_digest_invalid')
    return c

def inspect(media, challenge):
    d,m=portable_verify(media)
    c=_challenge(challenge)
    for k in ('snapshot_sha256','snapshot_evidence_sha256','snapshot_size',
              'source_cluster_id','test_value_sha256'):
        if m.get(k)!=c.get(k):raise ValueError('challenge_media_mismatch')
    if P.digest(d/'phase96-media-manifest.json')!=c['source_manifest_sha256']:
        raise ValueError('challenge_manifest_digest_mismatch')
    return d,m,c

def receive(media,challenge,receipt,receiver_label,storage_observation):
    if not isinstance(receiver_label,str) or not 3<=len(receiver_label.strip())<=100:
        raise ValueError('receiver_label_required')
    if not isinstance(storage_observation,str) or not 3<=len(storage_observation.strip())<=300:
        raise ValueError('storage_observation_required')
    d,m,c=inspect(media,challenge)
    target=_new(receipt,[d]); ch=_file(challenge)
    if target==ch:raise ValueError('receipt_overwrites_challenge')
    out={'schema':RECEIPT,'status':'RECEIVED_BYTES_VERIFIED_NO_INDEPENDENT_ATTESTATION',
         'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
         'challenge_sha256':P.digest(ch),'challenge_nonce':c['challenge_nonce'],
         'receiver_label_operator_supplied':receiver_label.strip(),
         'storage_observation_operator_supplied':storage_observation.strip(),
         'receiver_verified_as_independent':False,
         'snapshot_sha256':m['snapshot_sha256'],
         'snapshot_evidence_sha256':m['snapshot_evidence_sha256'],
         'snapshot_size':m['snapshot_size'],
         'media_manifest_sha256':P.digest(d/'phase96-media-manifest.json'),
         'media_path_observed':str(d),**policy()}
    out['seal_sha256']=O.seal(out)
    P._atomic_new(target,out)
    return out

def audit(media,challenge,receipt,output=None):
    d,m,c=inspect(media,challenge)
    rp=_file(receipt); r=P.load(rp)
    if r.get('schema')!=RECEIPT or r.get('status')!='RECEIVED_BYTES_VERIFIED_NO_INDEPENDENT_ATTESTATION' or \
       r.get('seal_sha256')!=O.seal(r) or r.get('production')!='BLOCKED' or \
       r.get('receiver_verified_as_independent') is not False:
        raise ValueError('custody_receipt_changed_or_invalid')
    if r.get('challenge_nonce')!=c['challenge_nonce'] or \
       r.get('challenge_sha256')!=P.digest(_file(challenge)) or \
       r.get('media_manifest_sha256')!=P.digest(d/'phase96-media-manifest.json'):
        raise ValueError('custody_chain_mismatch')
    for k in ('snapshot_sha256','snapshot_evidence_sha256','snapshot_size'):
        if r.get(k)!=m.get(k):raise ValueError('receipt_bytes_mismatch')
    report={'schema':AUDIT,'status':'CUSTODY_READBACK_AND_LOCAL_CHAIN_VERIFIED_NOT_EXTERNAL_ATTESTATION',
            'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'challenge_sha256':P.digest(_file(challenge)),
            'receipt_sha256':P.digest(rp),
            'snapshot_sha256':m['snapshot_sha256'],
            'same_physical_host_excluded':False,
            'encryption_proven':False,
            'external_signature_validated':False,
            'recovery_after_host_loss_executed':False,**policy()}
    report['seal_sha256']=O.seal(report)
    if output is not None:
        target=_new(output,[d]);P._atomic_new(target,report)
    return report
