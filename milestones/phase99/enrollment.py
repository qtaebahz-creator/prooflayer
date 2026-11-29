"""Phase 99: offline, fail-closed public-key enrollment and DR evidence gates.

An enrollment is an operator-approved *local trust configuration*. Its seal and
public-key fingerprint are not independent proof of identity, site separation,
TPM binding or hardware provenance. The registry digest must be pinned through
an independently controlled channel before checking later. No network, Docker,
secret copies, deletion, overwrites or automatic trust promotion.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import re
from milestones.phase92 import restore as P
from milestones.phase96 import offhost_evidence as M
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase95 import offhost as O

REGISTRY='prooflayer-phase99-witness-enrollment-v1'
REPORT='prooflayer-phase99-recovery-evidence-gates-v1'
HEX=re.compile(r'^[0-9a-f]{64}$')

def _sha_file(p):return P.digest(C._file(p))

def _new(path,media):return C._new(path,[media])

def _registry(path,pub,registry_pin):
    if not isinstance(registry_pin,str) or not HEX.fullmatch(registry_pin):raise ValueError('trusted_registry_digest_required')
    rp=C._file(path)
    if P.digest(rp)!=registry_pin:raise ValueError('untrusted_registry_digest')
    data=P.load(rp)
    if data.get('schema')!=REGISTRY or data.get('status')!='OPERATOR_ENROLLED_KEY_NOT_INDEPENDENT_IDENTITY' or \
        data.get('seal_sha256')!=O.seal(data):raise ValueError('invalid_enrollment_registry')
    fingerprint=A.public_fingerprint(C._file(pub).read_bytes())
    if data.get('public_key_fingerprint_sha256')!=fingerprint or data.get('public_key_pem_sha256')!=_sha_file(pub):
        raise ValueError('enrolled_key_disagrees')
    if data.get('independent_identity_verified') is not False or data.get('production')!='BLOCKED':
        raise ValueError('unexpected_trust_promotion')
    return data,fingerprint

def enroll(public_key,output,witness_id,verification_note,ack_local_pin=False):
    if not ack_local_pin:raise ValueError('ack_local_pin_required')
    if not isinstance(witness_id,str) or not 3<=len(witness_id.strip())<=80:raise ValueError('witness_id_required')
    if not isinstance(verification_note,str) or not 3<=len(verification_note.strip())<=250:raise ValueError('verification_note_required')
    pub=C._file(public_key)
    dest=_new(output,pub)
    record={'schema':REGISTRY,'status':'OPERATOR_ENROLLED_KEY_NOT_INDEPENDENT_IDENTITY',
         'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
         'witness_id_operator_supplied':witness_id.strip(),
         'key_verification_note_operator_supplied':verification_note.strip(),
         'public_key_fingerprint_sha256':A.public_fingerprint(pub.read_bytes()),
         'public_key_pem_sha256':P.digest(pub),
         'independent_identity_verified':False,'independent_host_verified':False,
         'external_root_of_trust_validated':False,'encryption_at_rest':'NOT_PROVEN',
         'storage_independence':'NOT_PROVEN','production':'BLOCKED'}
    record['seal_sha256']=O.seal(record)
    P._atomic_new(dest,record)
    return P.digest(dest),record

def verify_enrollment(enrollment,public_key,registry_pin):
    data,fingerprint=_registry(enrollment,public_key,registry_pin)
    return {'status':'ENROLLED_KEY_AND_REGISTRY_DIGEST_VERIFIED_NOT_IDENTITY_ATTESTED',
      'witness_id_operator_supplied':data['witness_id_operator_supplied'],
      'public_key_fingerprint_sha256':fingerprint,'registry_sha256':registry_pin,
      'independent_identity_verified':False,'storage_independence':'NOT_PROVEN',
      'dr_ready':False,'production':'BLOCKED'}

def assess(media,challenge,receipt,signed,public_key,enrollment,registry_pin,
           phase98_report=None,recovery_workspace=None,output=None):
    # Execute all cryptographic and exact-byte checks, not mere report inspection.
    d,m,c=C.inspect(media,challenge)
    registry,fingerprint=_registry(enrollment,public_key,registry_pin)
    signed_result=A.verify(media,challenge,receipt,signed,public_key,fingerprint)
    if phase98_report is not None:
        prior=P.load(C._file(phase98_report))
        for k in ('schema','status','signature_validated','trusted_key_fingerprint_matched',
                  'snapshot_sha256','attestation_sha256','challenge_sha256','receipt_sha256',
                  'public_key_fingerprint_sha256'):
            expected={'schema':A.REPORT,'status':'ED25519_SIGNATURE_AND_SNAPSHOT_CONTEXT_VERIFIED',
                'signature_validated':True,'trusted_key_fingerprint_matched':True}.get(k,signed_result.get(k))
            if prior.get(k)!=expected:raise ValueError('phase98_report_mismatch_'+k)
        if prior.get('production')!='BLOCKED' or prior.get('storage_independence')!='NOT_PROVEN':
            raise ValueError('phase98_report_overclaims')
    local_recovery=False
    recovery_digest=None
    if recovery_workspace is not None:
        # Prior Phase 96 verification is re-audited; no Docker or live reconnection.
        result=M.readiness(d,recovery_workspace)
        if not result['restore_evidence_verified'] or result['status']!='MEDIA_RECOVERY_EVIDENCE_VERIFIED_OFFHOST_NOT_PROVEN':
            raise ValueError('prior_recovery_not_verified')
        recovery_digest=_sha_file(pathlib.Path(recovery_workspace)/'phase96-verification-evidence.json')
        local_recovery=True
    gates={
        'registered_public_key_digest': 'PASS',
        'phase97_challenge_and_receipt': 'PASS',
        'phase98_cryptographic_signature': 'PASS',
        'phase98_prior_report_consistency': 'PASS' if phase98_report else 'NOT_CHECKED',
        'phase96_local_restore_evidence': 'PASS' if local_recovery else 'NOT_CHECKED',
        'independent_identity_provenance': 'NOT_PROVEN',
        'independent_host_and_fault_domain': 'NOT_PROVEN',
        'encrypted_at_rest': 'NOT_PROVEN',
        'physical_loss_recovery': 'NOT_PROVEN',
        'independently_measured_rto_rpo': 'NOT_PROVEN',
        'external_fencing_and_multi_host_ha': 'NOT_PROVEN',
    }
    record={'schema':REPORT,'status':'LOCAL_ENROLLMENT_AND_SIGNATURE_VERIFIED_DR_BLOCKED',
        'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'witness_id_operator_supplied':registry['witness_id_operator_supplied'],
        'registry_sha256':registry_pin,'public_key_fingerprint_sha256':fingerprint,
        'challenge_sha256':_sha_file(challenge),'receipt_sha256':_sha_file(receipt),
        'signed_attestation_sha256':_sha_file(signed),
        'phase98_report_sha256':_sha_file(phase98_report) if phase98_report else None,
        'phase96_recovery_evidence_sha256':recovery_digest,
        'snapshot_sha256':m['snapshot_sha256'],
        'snapshot_bytes_rechecked':True,'cryptographic_signature_validated':True,
        'operator_enrollment_verified':True,'independent_witness_identity':'NOT_PROVEN',
        'independent_host':'NOT_PROVEN','storage_independence':'NOT_PROVEN',
        'encryption_at_rest':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
        'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','ha':'NOT_PROVEN',
        'dr_ready':False,'production':'BLOCKED','production_ready':False,
        'docker_called':False,'snapshot_modified':False,'deletion_performed':False,
        'gates':gates,
        'notice':'Operator enrollment plus signature do not prove physical host identity, site independence or DR readiness.'}
    record['seal_sha256']=O.seal(record)
    if output is not None:P._atomic_new(_new(output,d),record)
    return record

def verify_report(report,media,challenge,receipt,signed,public_key,enrollment,registry_pin,
                  phase98_report=None,recovery_workspace=None):
    r=P.load(C._file(report))
    if r.get('schema')!=REPORT or r.get('seal_sha256')!=O.seal(r):raise ValueError('phase99_report_tampered')
    # timestamps intentionally differ; recompute all substantive fields.
    fresh=assess(media,challenge,receipt,signed,public_key,enrollment,registry_pin,
                 phase98_report,recovery_workspace)
    for key,value in fresh.items():
        if key in ('created_utc','seal_sha256'):continue
        if r.get(key)!=value:raise ValueError('phase99_report_evidence_mismatch_'+key)
    return {'status':'PHASE99_REPORT_REVERIFIED_NOT_EXTERNAL_ATTESTATION',
           'production':'BLOCKED','dr_ready':False,'storage_independence':'NOT_PROVEN'}

def policy():
    return {'status':'OFFLINE_POLICY_PASS_NO_DOCKER', 'phase':99,
            'independent_identity_verified':False,'host_attestation':'NOT_PROVEN',
            'storage_independence':'NOT_PROVEN','dr_ready':False,'production':'BLOCKED'}
