"""Phase102 physical second-host *procedure*, scoped recovery drill, fail-closed evidence.

Does not prove hardware provenance. When run on a second physical host,
operator can collect verifiable artifacts, but descriptions are declarations.
No network uploads, automatic destructive actions, or production readiness.
The restored snapshot may contain sensitive data. Require protected transport.
"""
from __future__ import annotations
import datetime as dt
import pathlib
import platform
import secrets
import time
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O
from milestones.phase96 import offhost_evidence as M
from milestones.phase97 import custody as C
from milestones.phase98 import attestation as A
from milestones.phase100 import evidence as V
from milestones.phase101 import recovery as R

SCHEMA='prooflayer-phase102-host-drill-v1'
PLAN='prooflayer-phase102-handoff-plan-v1'
STATUS='SECOND_HOST_DRILL_COMPLETED_SELF_REPORTED_HOST_NOT_ATTESTED'

def _utc():return dt.datetime.now(dt.timezone.utc).isoformat()
def policy():
 return {'phase':102,'production':'BLOCKED','dr_ready':False,'host_independence':'NOT_PROVEN',
         'independent_host_identity':'NOT_PROVEN','physical_host_loss_recovery':'NOT_PROVEN',
         'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','encryption_at_rest':'NOT_PROVEN',
         'ha_fencing':'NOT_PROVEN','automatic_cleanup':False,'uploads_performed':False}

def prepare(media,request,request_pin,output,source_host_label):
 R.inspect(media,request,request_pin)
 if not isinstance(source_host_label,str) or not 3<=len(source_host_label.strip())<=120:
  raise ValueError('source_label_required')
 root,m=C.portable_verify(media)
 target=C._new(output,[root])
 report={'schema':PLAN,'status':'HANDOFF_PLAN_CREATED','created_utc':_utc(),
         'nonce':secrets.token_hex(32),'source_host_operator_supplied':source_host_label.strip(),
         'request_sha256':request_pin,'snapshot_sha256':m['snapshot_sha256'],
         'snapshot_evidence_sha256':m['snapshot_evidence_sha256'],
         'source_media_manifest_sha256':P.digest(root/'phase96-media-manifest.json'),
         'snapshot_size_bytes':m['snapshot_size'],
         'notice':'Keep sensitive snapshot encrypted during transport. Host labels are operator claims, NOT hardware attestation.',
         **policy()}
 report['seal_sha256']=O.seal(report)
 P._atomic_new(target,report)
 return report

def plan_verify(plan,request,request_pin,media=None):
 if not isinstance(request_pin,str) or not A.HEX.fullmatch(request_pin):raise ValueError('trusted_request_pin_required')
 if P.digest(C._file(request))!=request_pin:raise ValueError('request_digest_mismatch')
 p=P.load(C._file(plan));q=V._request(request)
 if (p.get('schema')!=PLAN or p.get('status')!='HANDOFF_PLAN_CREATED' or
     p.get('seal_sha256')!=O.seal(p) or p.get('request_sha256')!=request_pin or
     p.get('snapshot_sha256')!=q['snapshot_sha256'] or
     p.get('source_media_manifest_sha256')!=q['source_media_manifest_sha256'] or
     not A.HEX.fullmatch(p.get('nonce','')) or p.get('production')!='BLOCKED' or
     p.get('host_independence')!='NOT_PROVEN'):
  raise ValueError('handoff_plan_invalid')
 if media is not None:
  R.inspect(media,request,request_pin)
  root,m=C.portable_verify(media)
  if (P.digest(root/'phase96-media-manifest.json')!=p['source_media_manifest_sha256'] or
      m['snapshot_sha256']!=p['snapshot_sha256'] or
      m['snapshot_evidence_sha256']!=p['snapshot_evidence_sha256']):
   raise ValueError('handoff_media_context_mismatch')
 return p

def drill(media,request,request_pin,plan,workspace,observer_host_label):
 p=plan_verify(plan,request,request_pin,media)
 if not isinstance(observer_host_label,str) or not 3<=len(observer_host_label.strip())<=120:
  raise ValueError('observer_label_required')
 # A matching operator claim is NOT evidence of an independent host.
 if observer_host_label.strip()==p['source_host_operator_supplied']:
  raise ValueError('observer_label_same_as_source')
 w=M._fresh(workspace,[C._file(plan),C._file(request),M._path(media)])
 start=_utc();t0=time.perf_counter_ns()
 r=R.exercise(media,request,request_pin,w,observer_host_label)
 elapsed=(time.perf_counter_ns()-t0)/1e9
 if r['status']!=R.STATUS:raise ValueError('phase101_drill_not_verified')
 # Recheck local proof, including snapshot + recovery/verification evidence.
 R.verify_report(w,request,request_pin,media)
 result={'schema':SCHEMA,'status':STATUS,'created_utc':_utc(),
         'started_utc':start,'handoff_plan_sha256':P.digest(C._file(plan)),
         'request_sha256':request_pin,'nonce':p['nonce'],
         'source_host_operator_supplied':p['source_host_operator_supplied'],
         'observer_host_operator_supplied':observer_host_label.strip(),
         'observed_os_operator_environment':platform.system(),
         'second_host_independently_attested':False,
         'phase101_report_sha256':P.digest(w/'phase101-recovery-evidence.json'),
         'snapshot_sha256':p['snapshot_sha256'],
         'source_cluster_id':r['source_cluster_id'],
         'restored_cluster_id':r['restored_cluster_id'],
         'restored_test_value_sha256':r['test_value_sha256'],
         'restore_to_verified_key_seconds':r['disposable_restore_to_verified_kv_seconds'],
         'local_preflight_plus_restore_and_verification_seconds':round(elapsed,6),
         'duration_scope':'local_monotonic_timed_phase101_copy_restore_key_verify_report_only',
         'rto_not_production':True,'rpo_not_measured':True,
         'external_recovery_witness_signature':'NOT_PROVEN',
         'independent_host_recovery':'NOT_PROVEN',
         **policy()}
 result['seal_sha256']=O.seal(result)
 P._atomic_new(w/'phase102-host-drill-evidence.json',result)
 return result

def verify_report(workspace,plan,request,request_pin,media=None):
 p=plan_verify(plan,request,request_pin,media)
 w=M._path(workspace)
 r=P.load(M._safe_file(w,'phase102-host-drill-evidence.json'))
 prior=R.verify_report(w,request,request_pin,media)
 prev=P.load(M._safe_file(w,'phase101-recovery-evidence.json'))
 expected={'schema':SCHEMA,'status':STATUS,'handoff_plan_sha256':P.digest(C._file(plan)),
           'request_sha256':request_pin,'nonce':p['nonce'],
           'source_host_operator_supplied':p['source_host_operator_supplied'],
           'snapshot_sha256':p['snapshot_sha256'],
           'phase101_report_sha256':P.digest(w/'phase101-recovery-evidence.json'),
           'source_cluster_id':prev['source_cluster_id'],
           'restored_cluster_id':prev['restored_cluster_id'],
           'restored_test_value_sha256':prev['test_value_sha256'],
           'restore_to_verified_key_seconds':prev['disposable_restore_to_verified_kv_seconds'],
           'second_host_independently_attested':False,
           'rto_not_production':True,'rpo_not_measured':True,
           'independent_host_recovery':'NOT_PROVEN',**policy()}
 if (r.get('seal_sha256')!=O.seal(r) or
     any(r.get(k)!=v for k,v in expected.items())):
  raise ValueError('phase102_report_tampered_or_inconsistent')
 if (not isinstance(r.get('observer_host_operator_supplied'),str) or
     len(r['observer_host_operator_supplied'])<3 or
     r['observer_host_operator_supplied']==p['source_host_operator_supplied']):
  raise ValueError('host_observer_missing_or_same')
 for key in ('restore_to_verified_key_seconds','local_preflight_plus_restore_and_verification_seconds'):
  value=r.get(key)
  if isinstance(value,bool) or not isinstance(value,(int,float)) or not 0<=value<86400:
   raise ValueError('invalid_measured_duration')
 return {'status':'HOST_DRILL_EVIDENCE_REVERIFIED_INDEPENDENCE_NOT_PROVEN',
         'restoration_seconds':r['restore_to_verified_key_seconds'],
         'total_scoped_seconds':r['local_preflight_plus_restore_and_verification_seconds'],
         'host_independence':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
         'dr_ready':False,'production':'BLOCKED'}
