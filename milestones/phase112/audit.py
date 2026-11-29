"""ProofLayer Phase112: offline release audit; explicitly NOT a production certification.
No Docker, network, snapshot decryption, private key access, or production probing.
A SHA256 integrity checksum is not a cryptographic signature or operator attestation.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
from milestones.phase95 import offhost as seal
from milestones.phase92 import restore as store
from milestones.phase111 import acceptance as acceptance
from milestones.phase110 import readiness as security
from milestones.phase109 import assessment as recovery

SCHEMA = 'prooflayer-phase112-final-offline-release-audit-v1'
REQUIRED_FILES = ('milestones/phase67/evidence-register.json', 'milestones/phase109/assessment.py', 'milestones/phase110/readiness.py', 'milestones/phase111/acceptance.py', 'scripts/run-phase111-acceptance.py', 'milestones/phase112/audit.py', 'scripts/run-phase112-release.py', 'tests/test_phase112_release.py')


def _root(path):
    p=pathlib.Path(path).resolve(strict=True)
    if not p.is_dir():raise ValueError('invalid_source_root')
    return p


def _safe_file(root, rel):
    p=root.joinpath(*rel.split('/'))
    if p.is_symlink() or not p.is_file() or not p.resolve(strict=True).is_relative_to(root):
        raise ValueError('missing_or_unsafe_source_'+rel)
    return p


def source_manifest(root):
    root=_root(root)
    return {k: hashlib.sha256(_safe_file(root,k).read_bytes()).hexdigest() for k in REQUIRED_FILES}


def audit(root, prior_acceptance_report=None):
    root=_root(root)
    contract=acceptance.integration_contract(root)
    sec=security.assess(root)
    dr=recovery.policy()
    if contract['production']!='BLOCKED' or sec['production']!='BLOCKED' or dr.get('production')!='BLOCKED':
        raise ValueError('prior_stage_production_policy_changed')
    if sec['offline_static_policy']!='PASS' or len(sec['production_gates'])!=13 or set(sec['production_gates'].values())!={'NOT_PROVEN'}:
        raise ValueError('security_evidence_gates_not_fail_closed')
    if dr.get('dr_ready') is not False or dr.get('independent_host')!='NOT_PROVEN':
        raise ValueError('recovery_evidence_invalid')
    known={'phase67':33,'phase109':34,'phase110':26,'phase111':18}
    acceptance_report='NOT_SUPPLIED'
    acceptance_counts=None
    if prior_acceptance_report:
        # Uses the Phase111 verifier; not a signature. Must belong outside tree.
        d=acceptance.verify(root,prior_acceptance_report)
        acceptance_report='SOURCE_MATCHED_AND_SHA256_CHECKED'
        acceptance_counts={k:{'run':v['tests_run'],'pass':v['tests_passed'],'skipped':v['tests_skipped']} for k,v in d['suites'].items()}
    return {
        'schema':SCHEMA, 'phase':112, 'audit_scope':'OFFLINE_FINAL_SOURCE_AND_POLICY_AUDIT_ONLY',
        'required_source_sha256':source_manifest(root),
        'prior_stage_contract':'PASS_OFFLINE_PRODUCTION_BLOCKED',
        'phase110_static_policy':sec['offline_static_policy'],
        'prior_acceptance_report':acceptance_report,
        'prior_acceptance_counts':acceptance_counts,
        'known_suite_test_counts':known,
        'phase110_symlink_skip_on_windows':'MAY_BE_SKIPPED_NOT_PASSED',
        'production_evidence_gates':dict(sec['production_gates']),
        'gate_count':len(sec['production_gates']),
        'actual_runtime_e2e':'NOT_PROVEN',
        'production_tls_and_network':'NOT_PROVEN',
        'independent_hosts_and_fencing':'NOT_PROVEN',
        'docker_at_rest_encryption':'NOT_PROVEN',
        'real_disaster_recovery':'NOT_PROVEN',
        'production_rto_rpo':'NOT_PROVEN',
        'approval_by_independent_operator':'NOT_PROVEN',
        'release_candidate_status':'OFFLINE_AUDITED_WITH_OPEN_PRODUCTION_GATES',
        'production_decision':'BLOCKED',
        'ready_for_production':False,
        'next_action':'Obtain independent operator-reviewed live evidence for 13 gates; run isolated security, HA, E2E and DR validation before any production authorization.',
        'notice':'Local tests and SHA256 checks do not certify production. No Docker, host probing, decrypt or secrets used.'
    }


def _output(root,path):
    root=_root(root); p=pathlib.Path(path)
    if not p.parent.is_dir() or p.exists() or p.is_symlink() or p.parent.is_symlink():
        raise ValueError('output_must_be_new_in_existing_directory')
    if p.resolve(strict=False).is_relative_to(root):
        raise ValueError('report_inside_source_tree')
    return p


def create_report(root,output,prior_acceptance_report=None):
    p=_output(root,output)
    a=audit(root,prior_acceptance_report)
    a['created_utc']=dt.datetime.now(dt.timezone.utc).isoformat()
    a['seal_sha256']=seal.seal(a)
    store._atomic_new(p,a)
    return a


def verify_report(root,path,prior_acceptance_report=None):
    root=_root(root); p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file() or p.resolve(strict=True).is_relative_to(root):
        raise ValueError('invalid_report_location')
    d=store.load(p)
    if d.get('schema')!=SCHEMA or d.get('seal_sha256')!=seal.seal(d):
        raise ValueError('report_integrity_failed')
    expected=audit(root,prior_acceptance_report)
    if set(d)!=set(expected)|{'created_utc','seal_sha256'}:
        raise ValueError('report_field_mismatch')
    for k,v in expected.items():
        if d.get(k)!=v:raise ValueError('source_or_report_changed_'+k)
    if not isinstance(d.get('created_utc'),str) or not d['created_utc']:
        raise ValueError('invalid_timestamp')
    return d
