"""Phase105: fail-closed, read-only consolidation of validated Phase103/104 evidence.

Records trustworthy cryptographic evidence, NOT independent host identity, production
RTO/RPO, encryption at rest, hardware provenance or DR readiness. No Docker calls.
"""
from __future__ import annotations
import datetime as dt
import pathlib
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase97 import custody as C
from milestones.phase103 import host_attestation as H
from milestones.phase104 import external_recovery as E

SCHEMA='prooflayer-phase105-dr-readiness-audit-v1'
STATUS='LOCAL_SIGNED_RECOVERY_EVIDENCE_CONSOLIDATED_DR_BLOCKED'

GATES=(
 'phase103_original_report_reverified',
 'phase104_challenge_pinned',
 'phase104_signed_second_recovery_reverified',
 'two_distinct_recovery_cluster_ids',
 'snapshot_digest_consistent',
 'two_distinct_ed25519_public_keys',
 'independent_physical_host_identity',
 'independent_physical_fault_domain',
 'independent_witness_identity',
 'encrypted_snapshot_storage',
 'physical_source_host_loss_recovery',
 'production_rto_target_met',
 'production_rpo_target_met',
 'external_fencing_and_multi_host_ha',
)

def policy():
 return {'independent_host':'NOT_PROVEN','independent_witness_identity':'NOT_PROVEN',
         'independent_fault_domain':'NOT_PROVEN','encryption_at_rest':'NOT_PROVEN',
         'physical_host_loss_recovery':'NOT_PROVEN','production_rto':'NOT_PROVEN',
         'production_rpo':'NOT_PROVEN','external_fencing_ha':'NOT_PROVEN',
         'dr_ready':False,'production_ready':False,'production':'BLOCKED',
         'docker_called':False,'automatic_cleanup':False,'snapshot_modified':False}

def utc():return dt.datetime.now(dt.timezone.utc).isoformat()

def _inputs(**items):
 # No raw private keys, snapshot bytes or absolute paths in the report.
 return {key:P.digest(C._file(value)) for key,value in items.items()}

def assess(*,original_workspace,second_workspace,plan,request,request_pin,
           original_attestation,original_public_key,original_fingerprint,original_report,
           challenge,challenge_pin,second_attestation,second_public_key,
           second_fingerprint,second_report,media_directory=None,output=None):
 E._pin(challenge,challenge_pin)
 E._pin(request,request_pin)
 original=H.verify_report(original_report,original_workspace,plan,request,request_pin,
                          original_attestation,original_public_key,original_fingerprint,media_directory)
 second=E.verify_report(second_report,challenge,plan,request,request_pin,second_workspace,
                        second_attestation,second_public_key,second_fingerprint,media_directory)
 # Re-derive cryptographically and structurally verified reports, never trust CLI labels.
 first=P.load(C._file(original_report));next_=P.load(C._file(second_report))
 c=E.inspect(challenge,request,request_pin,plan)
 if first.get('seal_sha256')!=O.seal(first) or next_.get('seal_sha256')!=O.seal(next_):
  raise ValueError('prior_report_seal_invalid')
 if next_.get('original_phase103_verification_sha256')!=P.digest(C._file(original_report)) or c.get('phase103_original_verification_sha256')!=P.digest(C._file(original_report)):
  raise ValueError('original_recovery_context_changed')
 old=P.load(C._file(pathlib.Path(original_workspace)/'phase102-host-drill-evidence.json'))
 new=P.load(C._file(pathlib.Path(second_workspace)/'phase102-host-drill-evidence.json'))
 if (old['restored_cluster_id']==new['restored_cluster_id'] or
     old['restored_cluster_id']==old['source_cluster_id'] or
     new['restored_cluster_id']==old['source_cluster_id']):raise ValueError('recovery_cluster_identity_collision')
 if not (old['snapshot_sha256']==new['snapshot_sha256']==c['snapshot_sha256']==first['snapshot_sha256']==next_['snapshot_sha256']):
  raise ValueError('snapshot_chain_inconsistent')
 if original_fingerprint==second_fingerprint:raise ValueError('witness_key_not_distinct')
 checks={key:('PASS' if i<6 else 'NOT_PROVEN') for i,key in enumerate(GATES)}
 inputs=_inputs(phase100_request=request,phase102_plan=plan,phase103_report=original_report,
                phase103_attestation=original_attestation,phase103_public_key=original_public_key,
                phase104_challenge=challenge,phase104_second_receipt=second_attestation,
                phase104_second_public_key=second_public_key,phase104_report=second_report,
                phase102_original_report=pathlib.Path(original_workspace)/'phase102-host-drill-evidence.json',
                phase102_second_report=pathlib.Path(second_workspace)/'phase102-host-drill-evidence.json')
 result={'schema':SCHEMA,'status':STATUS,'created_utc':utc(),
         'source_scope':'original_and_second_local_disposable_etcddrill_evidence',
         'verification_mode':'offline_complete_phase103_phase104_chained_reverification',
         'original_recovery_seconds':old['restore_to_verified_key_seconds'],
         'second_recovery_seconds':new['restore_to_verified_key_seconds'],
         'timing_notice':'Laboratory scoped timings; not production RTO or RPO.',
         'snapshot_sha256':old['snapshot_sha256'],'source_cluster_id':old['source_cluster_id'],
         'original_restored_cluster_id':old['restored_cluster_id'],
         'second_restored_cluster_id':new['restored_cluster_id'],
         'challenge_nonce':c['nonce'],
         'challenge_sha256':challenge_pin,'request_sha256':request_pin,
         'original_witness_public_key_fingerprint_sha256':original_fingerprint,
         'second_witness_public_key_fingerprint_sha256':second_fingerprint,
         'artifact_sha256':inputs,'gates':checks,
         'gates_pass':sum(v=='PASS' for v in checks.values()),
         'gates_not_proven':sum(v=='NOT_PROVEN' for v in checks.values()),
         'missing_evidence_requirements':[
          {'gate':k,'required':'Independent, externally verifiable evidence specific to this gate'}
          for k,v in checks.items() if v=='NOT_PROVEN'],
         'notice':'A different etcd cluster and distinct witness keys on the SAME Windows PC do not establish independent physical hosts.',
         **policy()}
 result['seal_sha256']=O.seal(result)
 if output is not None:
  protected=[original_workspace,second_workspace]+([media_directory] if media_directory else [])
  P._atomic_new(C._new(output,protected),result)
 return result

def verify_report(report,**inputs):
 saved=P.load(C._file(report));fresh=assess(**inputs)
 if (saved.get('schema')!=SCHEMA or saved.get('seal_sha256')!=O.seal(saved) or
     {k:v for k,v in saved.items() if k not in ('created_utc','seal_sha256')}!=
     {k:v for k,v in fresh.items() if k not in ('created_utc','seal_sha256')}):
  raise ValueError('phase105_report_changed_or_source_changed')
 return {'status':'PHASE105_REPORT_REVERIFIED_DR_STILL_BLOCKED',**policy()}
