"""Phase 94: read-only inspection of known Phase92/93 snapshot workspaces.

No deletion, pruning, Docker calls, automatic retention, or external attestation.
A SHA256 self-seal detects accidental change, not malicious rewriting by an
attacker controlling the report. Source snapshots can contain sensitive data.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
import re
from milestones.phase92 import restore as P
from milestones.phase93 import portability as Q

SCHEMA='prooflayer-phase94-recovery-audit-v1'
HEX=re.compile(r'^[0-9a-f]{64}$')

# Proposed policy, NOT implemented scheduler/deletion.
RETENTION={'status':'PROPOSAL_ONLY', 'daily_copies':7, 'weekly_copies':4,
           'monthly_copies':12, 'automatic_delete':False,
           'automatic_prune':False, 'minimum_verified_recovery_copies':2,
           'note':'These are example targets, not evidence of a configured retention system.'}

GATE_DESCRIPTIONS={
 'source_snapshot_integrity':'Source snapshot SHA256 verified locally',
 'portable_snapshot_integrity':'Transferred snapshot SHA256 verified locally',
 'two_isolated_restore_verdicts':'Two prior isolated-restoration PASS reports inspected',
 'restored_test_value_integrity':'Retained sample key digest matches Phase90 across restore reports',
 'independent_off_host_copy':'Independently verified off-host fault domain',
 'physical_storage_loss_restore':'Restoration proven after physical storage loss',
 'external_attestation':'Independently anchored or signed recovery evidence',
 'measured_rto_rpo':'Documented and measured recovery objectives',
 'independent_hosts_and_fencing':'Independent hosts with verified external fencing',
 'scheduled_retention_enforced':'Verified scheduled retention and protected immutable copies',
}

def policy():
    return dict(phase=94,scope='offline_readonly_known_phase92_phase93_workspaces',
                production='BLOCKED',production_ready=False,ha='NOT_PROVEN',
                rpo='NOT_PROVEN',rto='NOT_PROVEN',off_host='NOT_PROVEN',
                external_fencing_executed=False,source_cluster_modified_by_phase94=False,
                backup_files_modified_by_phase94=False,automatic_deletion=False)

def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('utf-8')

def seal(data):
    return hashlib.sha256(canonical({k:v for k,v in data.items() if k!='report_sha256'})).hexdigest()

def safe_dir(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_dir():raise ValueError('workspace_missing_or_symlink')
    p=p.resolve(strict=True)
    # Block symlink on a known snapshot, evidence or transfer metadata.
    for name in ('snapshot.db','snapshot-evidence.json','verification-evidence.json',
                 'restore-evidence.json','transfer-evidence.json','phase93-verification-evidence.json'):
        if (p/name).is_symlink():raise ValueError('workspace_contains_symlink_'+name)
    return p

def _hex(value):return isinstance(value,str) and bool(HEX.fullmatch(value))

def _validated_records(phase92,phase93):
    s=safe_dir(phase92);d=safe_dir(phase93)
    if s==d or s in d.parents or d in s.parents:raise ValueError('workspace_overlap_refused')
    original,verdict92,_=Q._phase92_source(s)
    transfer=Q.inspect_transfer(d)
    verdict93=P.load(d/'phase93-verification-evidence.json')
    if verdict93.get('schema')!=Q.SCHEMA or verdict93.get('stage')!='second_restore_verified' or verdict93.get('status')!='PASS':
        raise ValueError('phase93_verified_restore_required')
    if verdict93.get('source_cluster_id')!=original['source_cluster_id']:
        raise ValueError('phase93_source_cluster_mismatch')
    if verdict93.get('snapshot_sha256')!=original['snapshot_sha256'] or transfer['snapshot_sha256']!=original['snapshot_sha256']:
        raise ValueError('snapshot_chain_digest_mismatch')
    if verdict93.get('test_value_sha256')!=original['test_value_sha256'] or transfer['test_value_sha256']!=original['test_value_sha256']:
        raise ValueError('retained_value_digest_mismatch')
    if not _hex(original['snapshot_sha256']) or not _hex(original['test_value_sha256']):
        raise ValueError('invalid_evidence_hash')
    if verdict93.get('new_restored_cluster_id') in (original['source_cluster_id'],verdict92['restored_cluster_id']) or \
       not isinstance(verdict93.get('new_restored_cluster_id'),int):
        raise ValueError('phase93_restored_cluster_reused')
    if verdict93.get('new_restored_container')==verdict92.get('restored_container'):
        raise ValueError('restored_container_reused')
    # Evidence chain for second restore must reference the live Phase92 verification file.
    if transfer.get('phase92_verification_evidence_sha256')!=P.digest(s/'verification-evidence.json'):
        raise ValueError('phase92_verification_changed_after_transfer')
    if transfer.get('phase92_restore_evidence_sha256')!=P.digest(s/'restore-evidence.json'):
        raise ValueError('phase92_restore_changed_after_transfer')
    if verdict93.get('verification_evidence_sha256')!=P.digest(d/'verification-evidence.json'):
        raise ValueError('phase93_live_verification_changed')
    live93=P.load(d/'verification-evidence.json')
    if live93.get('status')!='PASS' or live93.get('stage')!='restored_key_verified':
        raise ValueError('phase93_live_verification_not_pass')
    if live93.get('restored_cluster_id')!=verdict93['new_restored_cluster_id'] or \
       live93.get('test_value_sha256')!=original['test_value_sha256'] or \
       live93.get('disposable_key')!=original['disposable_key']:
        raise ValueError('phase93_live_verification_disagrees')
    if live93.get('restored_container')!=verdict93.get('new_restored_container'):
        raise ValueError('phase93_live_container_disagrees')
    if verdict93.get('source_cluster_modified_by_phase93') is not False or \
       verdict93.get('phase92_workspace_modified_by_phase93') is not False:
        raise ValueError('source_preservation_not_attested')
    inventory=[]
    for role,root in [('phase92_source',s),('phase93_portable',d)]:
        snap=root/'snapshot.db'
        inventory.append({'role':role,'workspace':str(root),'snapshot_file':'snapshot.db',
          'size_bytes':snap.stat().st_size,'sha256':P.digest(snap),
          'evidence_files':{name:P.digest(root/name) for name in (
           ['snapshot-evidence.json','restore-evidence.json','verification-evidence.json'] if role=='phase92_source' else
           ['snapshot-evidence.json','transfer-evidence.json','restore-evidence.json','verification-evidence.json','phase93-verification-evidence.json'])},
          'storage_fault_domain':'UNVERIFIED_LOCAL_PATH', 'external_worm_protection':'NOT_PROVEN'})
    if inventory[0]['sha256']!=inventory[1]['sha256']:
        raise ValueError('source_and_portable_snapshot_bytes_differ')
    return original,verdict92,verdict93,inventory

def make_report(phase92,phase93):
    src,v92,v93,inventory=_validated_records(phase92,phase93)
    gates={key:{'description':value,'status':('PASS' if key in (
       'source_snapshot_integrity','portable_snapshot_integrity','two_isolated_restore_verdicts',
       'restored_test_value_integrity') else 'NOT_PROVEN')}
       for key,value in GATE_DESCRIPTIONS.items()}
    report={'schema':SCHEMA,'status':'AUDIT_PASS_DR_NOT_READY',
            'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'inventory':inventory,'retention_policy':RETENTION.copy(),
            'recovery_evidence':{'source_cluster_id':src['source_cluster_id'],
                  'phase92_restored_cluster_id':v92['restored_cluster_id'],
                  'phase93_restored_cluster_id':v93['new_restored_cluster_id'],
                  'snapshot_sha256':src['snapshot_sha256'],
                  'sample_test_key_sha256':hashlib.sha256(src['disposable_key'].encode()).hexdigest(),
                  'sample_value_sha256':src['test_value_sha256'],
                  'phase92_verdict':'PASS','phase93_verdict':'PASS'},
            'gates':gates,'all_production_dr_gates_pass':False,
            'independent_external_attestation':False,
            'warning':'LOCAL_HASH_ONLY_NOT_INDEPENDENT_ATTESTATION',**policy()}
    report['report_sha256']=seal(report)
    return report

def write_report(phase92,phase93,output):
    report=make_report(phase92,phase93)
    out=pathlib.Path(output)
    roots=(pathlib.Path(phase92).resolve(),pathlib.Path(phase93).resolve())
    # Canonicalize both sides: Windows may supply 8.3 short paths for
    # temp directories while resolve() expands them to long names.
    # Using absolute() only on the output silently bypasses the guard.
    if out.is_symlink():
        raise ValueError('audit_report_symlink_refused')
    target=out.resolve(strict=False)
    if any(target==r or r in target.parents for r in roots):
        raise ValueError('audit_report_inside_snapshot_workspace_refused')
    P._atomic_new(out,report)
    return report

def verify_report(path,phase92=None,phase93=None):
    report=P.load(path)
    if report.get('schema')!=SCHEMA or not _hex(report.get('report_sha256')) or seal(report)!=report['report_sha256']:
        raise ValueError('audit_report_seal_mismatch')
    if report.get('production')!='BLOCKED' or report.get('all_production_dr_gates_pass') is not False:
        raise ValueError('production_gate_changed')
    if report.get('retention_policy')!=RETENTION or report.get('automatic_deletion') is not False:
        raise ValueError('retention_policy_changed')
    for key,item in report.get('gates',{}).items():
        if key not in GATE_DESCRIPTIONS or item.get('status') not in ('PASS','NOT_PROVEN'):
            raise ValueError('invalid_gate_status')
    if set(report.get('gates',{}))!=set(GATE_DESCRIPTIONS):raise ValueError('missing_gates')
    if phase92 is not None or phase93 is not None:
        if not (phase92 and phase93):raise ValueError('both_workspaces_required_for_reaudit')
        current=make_report(phase92,phase93)
        for key in ('inventory','recovery_evidence','gates','retention_policy','scope','production'):
            if report[key]!=current[key]:raise ValueError('live_source_evidence_changed_'+key)
    return report

def rehearse():
    return {'status':'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',
            'retention_policy':RETENTION.copy(),'gates_count':len(GATE_DESCRIPTIONS),
            'no_deletion':True,'no_docker_calls':True,**policy()}
