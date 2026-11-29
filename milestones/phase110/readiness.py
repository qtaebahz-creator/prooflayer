"""Fail-closed, offline, non-sensitive security/HA evidence inventory.

This never probes hosts, reads private keys, operates Docker, or promotes production.
A SHA256-sealed inventory is integrity detection, NOT a digital signature or trust anchor.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
from milestones.phase95 import offhost as O
from milestones.phase92 import restore as P

SCHEMA = 'prooflayer-phase110-security-ha-readiness-v1'
FILES = (
    'milestones/phase67/inventory-template.json',
    'milestones/phase67/security-template.json',
    'milestones/phase67/fencing-contract.json',
    'milestones/phase67/evidence-register.json',
    'milestones/phase109/assessment.py',
    'milestones/phase108/recovery.py',
    'milestones/phase107/encrypted_backup.py',
)
GATES = (
    'independent_hosts_and_failure_domains', 'etcd_peer_and_client_mtls_live_verified',
    'patroni_https_and_auth_live_verified', 'network_default_deny_live_verified',
    'tls_revocation_and_rotation_exercised', 'separate_fencing_authority_live_verified',
    'old_writer_fenced_before_promotion', 'quorum_and_partition_failure_injection',
    'synchronous_commit_and_consistency_evidence', 'encrypted_docker_and_recovery_storage',
    'independent_recovery_and_application_e2e', 'approved_production_rto_rpo',
    'change_control_and_operator_attestation',
)

def _file(root, rel):
    base = pathlib.Path(root).resolve(strict=True)
    if not base.is_dir(): raise ValueError('source_root_not_directory')
    x = base.joinpath(*rel.split('/'))
    if x.is_symlink() or not x.is_file() or not x.resolve(strict=True).is_relative_to(base):
        raise ValueError('missing_or_unsafe_source_' + rel)
    return x

def _load(root, rel):
    return json.loads(_file(root, rel).read_text(encoding='utf-8'))

def _check_policy(root):
    s=_load(root,'milestones/phase67/security-template.json')
    f=_load(root,'milestones/phase67/fencing-contract.json')
    inv=_load(root,'milestones/phase67/inventory-template.json')
    ev=_load(root,'milestones/phase67/evidence-register.json')
    safety_flags={
        'etcd_peer_tls_required':s.get('etcd',{}).get('peer_tls_required') is True,
        'etcd_client_tls_required':s.get('etcd',{}).get('client_tls_required') is True,
        'peer_identity_verification':s.get('etcd',{}).get('verify_peer_identity') is True,
        'patroni_https_required':s.get('patroni',{}).get('https_required') is True,
        'patroni_rest_auth_required':s.get('patroni',{}).get('rest_auth_required') is True,
        'patroni_client_auth_required':s.get('patroni',{}).get('client_auth_required') is True,
        'network_default_deny_policy':s.get('network',{}).get('default_deny') is True,
        'fencing_unknown_blocks':f.get('unknown_outcome')=='BLOCK',
        'fencing_failure_blocks':f.get('failure_outcome')=='BLOCK',
        'fresh_independent_fencing_confirmation':f.get('require_fresh_controller_confirmation') is True,
        'fencing_identity_match':f.get('require_identity_match') is True,
        'old_writer_off_before_promotion_policy':f.get('verified_off_before_new_writer') is True,
        'no_embedded_private_keys_policy':s.get('no_embedded_private_keys') is True,
    }
    # Do not accept surprising claims that the old templates represent a live rollout.
    template_only=(s.get('scope')=='CONFIG_TEMPLATE_ONLY' and
        f.get('scope')=='CONTRACT_NO_EXECUTOR' and f.get('executor_configured') is False and
        inv.get('scope')=='TEMPLATE_NOT_DEPLOYED' and
        ev.get('scope')=='EVIDENCE_REGISTER_NOT_COLLECTED')
    if not isinstance(ev.get('required'),list) or not ev['required']:
        raise ValueError('invalid_evidence_register')
    counts={}
    for item in ev['required']:
        if not isinstance(item,dict) or not isinstance(item.get('type'),str) or not item['type']:
            raise ValueError('invalid_evidence_entry')
        status=item.get('status')
        if status not in ('MISSING','NOT_PROVEN','PENDING','REVIEWED','PASS'):
            raise ValueError('unknown_evidence_status')
        counts[status]=counts.get(status,0)+1
    return safety_flags,template_only,counts

def assess(root):
    base=pathlib.Path(root).resolve(strict=True)
    items=[{'relative_path':rel,'sha256':hashlib.sha256(_file(base,rel).read_bytes()).hexdigest()}
           for rel in FILES]
    flags,template_only,evidence_counts=_check_policy(base)
    static_ok=all(flags.values()) and template_only
    return {
      'schema':SCHEMA,'phase':110,'source_files_sha256':items,
      'static_policy_controls':flags,
      'static_template_scope_verified':template_only,
      'offline_static_policy':'PASS' if static_ok else 'BLOCKED',
      'phase67_evidence_status_counts':evidence_counts,
      'production_gates':{gate:'NOT_PROVEN' for gate in GATES},
      'independent_host':'NOT_PROVEN','tls_runtime':'NOT_PROVEN',
      'fencing_runtime':'NOT_PROVEN','ha_runtime':'NOT_PROVEN',
      'docker_storage_encryption':'NOT_PROVEN',
      'production_rto_rpo':'NOT_PROVEN','production':'BLOCKED',
      'security_ha_ready':False,
      'safety_notice':'OFFLINE SOURCE INVENTORY ONLY: no Docker, no private keys, no host probes, no production attestation.',
    }

def create_report(root,output):
    base=pathlib.Path(root).resolve(strict=True)
    out=pathlib.Path(output)
    if not out.parent.is_dir() or out.exists() or out.is_symlink() or out.parent.is_symlink():
        raise ValueError('output_must_be_new_in_existing_directory')
    target=out.resolve(strict=False)
    if target.is_relative_to(base):
        raise ValueError('output_inside_source_tree_not_allowed')
    r=assess(base)
    r['created_utc']=dt.datetime.now(dt.timezone.utc).isoformat()
    r['seal_sha256']=O.seal(r)
    P._atomic_new(out,r)
    return r

def verify_report(root,report):
    saved=P.load(_checked_report_file(root,report))
    if saved.get('schema')!=SCHEMA or saved.get('seal_sha256')!=O.seal(saved):
        raise ValueError('report_integrity_check_failed')
    expected=assess(root)
    if set(saved)!=set(expected)|{'created_utc','seal_sha256'}:
        raise ValueError('report_fields_changed')
    if any(saved.get(k)!=v for k,v in expected.items()):
        raise ValueError('source_or_report_changed')
    if not isinstance(saved.get('created_utc'),str) or not saved['created_utc']:
        raise ValueError('report_timestamp_missing')
    return expected

def _checked_report_file(root,report):
    root=pathlib.Path(root).resolve(strict=True)
    p=pathlib.Path(report)
    if p.is_symlink() or not p.is_file() or p.resolve(strict=True).is_relative_to(root):
        raise ValueError('invalid_report_location')
    return p
