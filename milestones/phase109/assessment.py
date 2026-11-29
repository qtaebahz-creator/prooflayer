"""Phase109: bounded drill objectives; no invented production RTO or RPO.

All analysis and verification read existing evidence. Optional exercise invokes
Phase108's isolated disposable restore ONLY into a fresh, operator-confirmed
encrypted workspace, without any source Docker modifications or auto cleanup.
"""
from __future__ import annotations
import datetime as dt
import math
import pathlib
import secrets
from milestones.phase107 import encrypted_backup as E
from milestones.phase108 import recovery as R
from milestones.phase92 import restore as P
from milestones.phase95 import offhost as O

PLAN_SCHEMA='prooflayer-phase109-dr-objective-plan-v1'
REPORT_SCHEMA='prooflayer-phase109-scoped-dr-assessment-v1'
STATUS='SCOPED_DISPOSABLE_RECOVERY_ASSESSED_PRODUCTION_DR_NOT_PROVEN'
GATES=('encrypted_package_manifest','phase108_disposable_restore_evidence',
       'verified_recovery_test_key','bounded_scoped_restore_duration',
       'independent_physical_host','end_to_end_application_recovery',
       'approved_production_rto_measured','approved_production_rpo_measured',
       'destination_encryption_attested','multi_host_fencing_attested')

def _utc():return dt.datetime.now(dt.timezone.utc).isoformat()

def _target(v,name):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or not 0<v<=86400*7:
        raise ValueError('invalid_'+name)
    return round(float(v),6)

def _label(v):
    if not isinstance(v,str) or not 4<=len(v.strip())<=100 or any(ord(c)<32 for c in v):
        raise ValueError('invalid_drill_id')
    return v.strip()

def _fresh_file(path,protected):
    p=pathlib.Path(path)
    if p.exists() or p.is_symlink() or not p.parent.is_dir() or p.parent.is_symlink():
        raise ValueError('output_must_be_new_in_existing_directory')
    target=p.resolve(strict=False)
    for src in protected:
        source=pathlib.Path(src).resolve(strict=True)
        if target==source or source==target.parent or source in target.parents:
            raise ValueError('output_inside_protected_evidence')
    return p

def policy():
    return {'phase':109,'production':'BLOCKED','dr_ready':False,
        'independent_host':'NOT_PROVEN','production_rto':'NOT_PROVEN',
        'production_rpo':'NOT_PROVEN','full_service_recovery':'NOT_PROVEN',
        'source_cluster_modified':False,'automatic_cleanup':False}

def create_plan(package,pin,output,drill_id,rto_target_seconds,rpo_target_seconds):
    source,m,_=E._manifest(package,pin)
    path=_fresh_file(output,[source])
    plan={'schema':PLAN_SCHEMA,'created_utc':_utc(),
          'drill_id':_label(drill_id),'nonce':secrets.token_hex(32),
          'encrypted_manifest_sha256':pin,
          'snapshot_sha256':m['source_media_snapshot_sha256'],
          'lab_scoped_duration_budget_seconds':_target(rto_target_seconds,'scoped_budget'),
          'proposed_rpo_objective_seconds':_target(rpo_target_seconds,'rpo_objective'),
          'objective_status':'OPERATOR_PROPOSED_NOT_PRODUCTION_APPROVED',
          'boundary':'phase108_encrypted_decrypt_disposable_etcd_restore_and_test_key_only',
          'source_last_commit_evidence':'MISSING',
          'production_incident_detection':'NOT_MEASURED',**policy()}
    plan['seal_sha256']=O.seal(plan)
    P._atomic_new(path,plan)
    return plan

def check_plan(package,pin,plan_path):
    root,m,_=E._manifest(package,pin)
    plan=P.load(E._safe_file(plan_path))
    if (plan.get('schema')!=PLAN_SCHEMA or plan.get('seal_sha256')!=O.seal(plan)
        or plan.get('encrypted_manifest_sha256')!=pin
        or plan.get('snapshot_sha256')!=m['source_media_snapshot_sha256']
        or plan.get('boundary')!='phase108_encrypted_decrypt_disposable_etcd_restore_and_test_key_only'
        or plan.get('objective_status')!='OPERATOR_PROPOSED_NOT_PRODUCTION_APPROVED'
        or plan.get('source_last_commit_evidence')!='MISSING'
        or plan.get('production_incident_detection')!='NOT_MEASURED'
        or len(plan.get('nonce',''))!=64 or any(c not in '0123456789abcdef' for c in plan['nonce'])
        or any(plan.get(k)!=v for k,v in policy().items())):
        raise ValueError('untrusted_or_modified_phase109_plan')
    _label(plan.get('drill_id'))
    _target(plan.get('lab_scoped_duration_budget_seconds'),'scoped_budget')
    _target(plan.get('proposed_rpo_objective_seconds'),'rpo_objective')
    return plan

def _assessment(package,pin,plan_path,workspace):
    plan=check_plan(package,pin,plan_path)
    verified=R.verify_report(package,pin,workspace)
    w=pathlib.Path(workspace)
    evidence=P.load(E._safe_file(w/'phase108-encrypted-recovery-evidence.json'))
    source,m,_=E._manifest(package,pin)
    elapsed=evidence['decrypt_restore_verify_scoped_seconds']
    restore=evidence['restore_to_verified_key_seconds']
    if (verified.get('restore_to_verified_key_seconds')!=restore
        or evidence.get('source_snapshot_sha256')!=plan['snapshot_sha256']
        or evidence.get('encrypted_manifest_sha256')!=pin):
        raise ValueError('phase108_recovery_not_bound_to_phase109_plan')
    indicator='WITHIN_LAB_BUDGET' if elapsed<=plan['lab_scoped_duration_budget_seconds'] else 'OVER_LAB_BUDGET'
    gates={'encrypted_package_manifest':'PASS',
           'phase108_disposable_restore_evidence':'PASS',
           'verified_recovery_test_key':'PASS',
           'bounded_scoped_restore_duration':'PASS',
           'independent_physical_host':'NOT_PROVEN',
           'end_to_end_application_recovery':'NOT_PROVEN',
           'approved_production_rto_measured':'NOT_PROVEN',
           'approved_production_rpo_measured':'NOT_PROVEN',
           'destination_encryption_attested':'NOT_PROVEN',
           'multi_host_fencing_attested':'NOT_PROVEN'}
    return {'schema':REPORT_SCHEMA,'status':STATUS,
            'plan_sha256':P.digest(E._safe_file(plan_path)),
            'phase108_report_sha256':P.digest(E._safe_file(w/'phase108-encrypted-recovery-evidence.json')),
            'encrypted_manifest_sha256':pin,
            'snapshot_sha256':plan['snapshot_sha256'],
            'phase108_source_cluster_id':evidence['source_cluster_id'],
            'phase108_restored_cluster_id':evidence['restored_cluster_id'],
            'phase108_restored_test_value_sha256':evidence['test_value_sha256'],
            'lab_restore_to_verified_key_seconds':restore,
            'lab_decrypt_restore_verify_seconds':elapsed,
            'lab_duration_budget_seconds':plan['lab_scoped_duration_budget_seconds'],
            'lab_budget_indicator':indicator,
            'proposed_rpo_objective_seconds':plan['proposed_rpo_objective_seconds'],
            'rpo_observed_seconds':None,
            'production_rto_observed_seconds':None,
            'production_rto_target_met':'NOT_PROVEN',
            'production_rpo_target_met':'NOT_PROVEN',
            'timing_notice':'LAB SCOPED measurement only. No outage detection, service recovery, external host, or commit chronology.',
            'gates':gates,'gates_pass':4,'gates_not_proven':6,
            'drill_id':plan['drill_id'],
            'source_plaintext_sensitive':True,
            **policy()}

def assess(package,pin,plan_path,workspace,output):
    path=_fresh_file(output,[E._dir(package),E._dir(workspace)])
    if path.resolve(strict=False)==pathlib.Path(plan_path).resolve(strict=True):
        raise ValueError('output_overlaps_plan')
    result=_assessment(package,pin,plan_path,workspace)
    result['created_utc']=_utc()
    result['seal_sha256']=O.seal(result)
    P._atomic_new(path,result)
    return result

def verify_report(package,pin,plan_path,workspace,report):
    actual=P.load(E._safe_file(report))
    if actual.get('schema')!=REPORT_SCHEMA or actual.get('status')!=STATUS or actual.get('seal_sha256')!=O.seal(actual):
        raise ValueError('phase109_report_modified')
    expected=_assessment(package,pin,plan_path,workspace)
    for key,val in expected.items():
        if actual.get(key)!=val:raise ValueError('phase109_context_changed_'+key)
    if set(actual)!=(set(expected)|{'created_utc','seal_sha256'}):
        raise ValueError('phase109_unknown_or_missing_fields')
    if not isinstance(actual['created_utc'],str) or not actual['created_utc']:
        raise ValueError('invalid_created_time')
    return {'status':'PHASE109_SCOPED_REPORT_REVERIFIED_PRODUCTION_DR_BLOCKED',**policy()}

def exercise(package,pin,plan_path,workspace,report,observer_label,passphrase):
    """Explicitly disposable. Caller must handle acknowledgments and storage checks."""
    check_plan(package,pin,plan_path)
    # Reject report target before any plaintext or Docker operation.
    _fresh_file(report,[E._dir(package)])
    w=pathlib.Path(workspace)
    if w.exists() or w.is_symlink() or not w.parent.is_dir():
        raise ValueError('fresh_recovery_workspace_required')
    if not isinstance(observer_label,str) or len(observer_label.strip())<3:
        raise ValueError('observer_label_required')
    R.exercise(package,pin,passphrase,workspace,observer_label)
    return assess(package,pin,plan_path,workspace,report)
