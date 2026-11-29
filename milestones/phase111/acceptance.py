"""Phase111 offline integration acceptance, never production certification.

Tests are run as separate processes against the local source; no Docker / host networking,
no decrypt, no external evidence reading. SHA-256 is an integrity check, NOT a signature.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
from milestones.phase110 import readiness as security
from milestones.phase95 import offhost as seal
from milestones.phase92 import restore as storage

SCHEMA="prooflayer-phase111-offline-acceptance-v1"
SUITES=(('phase67','test_phase67_readiness.py'),('phase109','test_phase109_dr.py'),('phase110','test_phase110_readiness.py'),('phase111','test_phase111_acceptance.py'))
ROOT_FILES=tuple(sorted(set(security.FILES+('milestones/phase109/assessment.py','milestones/phase110/readiness.py','scripts/run-phase109-dr.py','scripts/run-phase110-readiness.py','milestones/phase111/acceptance.py','scripts/run-phase111-acceptance.py','tests/test_phase111_acceptance.py'))))
EXPECTED={'phase67':33,'phase109':34,'phase110':26,'phase111':18}

def _root(root):
    root=pathlib.Path(root).resolve(strict=True)
    if not root.is_dir(): raise ValueError('invalid_source_root')
    return root

def _file(root,rel):
    p=root.joinpath(*rel.split('/'))
    if p.is_symlink() or not p.is_file() or not p.resolve(strict=True).is_relative_to(root):
        raise ValueError('missing_or_unsafe_source_'+rel)
    return p

def source_hashes(root):
    root=_root(root)
    return {rel:hashlib.sha256(_file(root,rel).read_bytes()).hexdigest() for rel in ROOT_FILES}

def integration_contract(root):
    root=_root(root)
    prior=security.assess(root)
    if prior['offline_static_policy']!='PASS' or prior['production']!='BLOCKED' or prior['security_ha_ready'] is not False:
        raise ValueError('phase110_static_policy_failed')
    if set(prior['production_gates'].values())!={'NOT_PROVEN'} or len(prior['production_gates'])!=13:
        raise ValueError('phase110_gates_must_remain_unproven')
    from milestones.phase109 import assessment as dr
    drp=dr.policy()
    if drp.get('production')!='BLOCKED' or drp.get('dr_ready') is not False or drp.get('independent_host')!='NOT_PROVEN':
        raise ValueError('phase109_dr_status_not_blocked')
    if any(drp.get(x)!='NOT_PROVEN' for x in ('production_rto','production_rpo','full_service_recovery')):
        raise ValueError('phase109_rto_rpo_improperly_proven')
    return {'phase109_dr_policy':'PASS_OFFLINE_BLOCKED','phase110_security_policy':'PASS_OFFLINE_BLOCKED',
            'production_gate_count':len(prior['production_gates']),
            'actual_restoration':'NOT_EXECUTED','runtime_ha':'NOT_PROVEN',
            'multi_tenant_runtime':'NOT_PROVEN','application_e2e_runtime':'NOT_PROVEN',
            'production':'BLOCKED'}

def run_suite(root, name, pattern):
    root=_root(root)
    env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONPATH']=str(root)
    cmd=[sys.executable,'-B','-m','unittest','discover','-s','tests','-p',pattern,'-v']
    try:
        cp=subprocess.run(cmd,cwd=str(root),env=env,text=True,capture_output=True,timeout=180)
    except subprocess.TimeoutExpired:
        raise ValueError('test_suite_timeout_'+name)
    output=cp.stdout+'\n'+cp.stderr
    found=re.search(r'Ran (\d+) tests? in',output)
    if cp.returncode!=0 or not found or 'FAILED (' in output or not re.search(r'^OK(?: \(skipped=\d+\))?\s*$',output,re.M):
        raise ValueError('test_suite_failed_'+name+'_'+str(cp.returncode))
    count=int(found.group(1))
    if count!=EXPECTED[name]:raise ValueError('test_count_drift_'+name)
    m=re.search(r'^OK \(skipped=(\d+)\)',output,re.M)
    skipped=int(m.group(1)) if m else 0
    if skipped and name!='phase110':raise ValueError('unexpected_skips_'+name)
    if skipped>1:raise ValueError('unexpected_skip_count_'+name)
    return {'tests_run':count,'tests_skipped':skipped,'tests_passed':count-skipped,
            'status':'PASS_WITH_KNOWN_SKIP' if skipped else 'PASS',
            'limitation':'Windows symlink negative test may skip; not a security attestation' if skipped else None}

def assess(root,run_tests=True):
    root=_root(root)
    h=source_hashes(root)
    contract=integration_contract(root)
    suites={}
    if run_tests:
        for name,pattern in SUITES:suites[name]=run_suite(root,name,pattern)
    return {'schema':SCHEMA,'phase':111,'scope':'OFFLINE_TEST_INTEGRATION_ONLY',
            'sources_sha256':h,'contract':contract,'suites':suites,
            'test_execution':'COMPLETED' if run_tests else 'NOT_EXECUTED',
            'operator_host_attestation':'NOT_PROVEN',
            'real_docker_restore':'NOT_EXECUTED','independent_multi_host_ha':'NOT_PROVEN',
            'application_end_to_end':'NOT_PROVEN','production_rto_rpo':'NOT_PROVEN',
            'production_security':'NOT_PROVEN','production':'BLOCKED',
            'acceptance':'OFFLINE_ONLY_WITH_UNPROVEN_RUNTIME_GATES' if run_tests else 'CONTRACT_ONLY',
            'ready_for_production':False,
            'notice':'No Docker, no secrets, no snapshot, no live hosts; tests may skip symlink on Windows. SHA256 seal is not authentication.'}

def _new_output(root,out):
    root=_root(root); p=pathlib.Path(out)
    if not p.parent.is_dir() or p.exists() or p.is_symlink() or p.parent.is_symlink():
        raise ValueError('output_must_be_new_in_existing_directory')
    if p.resolve(strict=False).is_relative_to(root):raise ValueError('report_inside_source_tree')
    return p

def report(root,out):
    p=_new_output(root,out)
    data=assess(root,True)
    data['created_utc']=dt.datetime.now(dt.timezone.utc).isoformat()
    data['seal_sha256']=seal.seal(data)
    storage._atomic_new(p,data)
    return data

def verify(root,report_path):
    root=_root(root);p=pathlib.Path(report_path)
    if p.is_symlink() or not p.is_file() or p.resolve(strict=True).is_relative_to(root):raise ValueError('invalid_report_location')
    d=storage.load(p)
    if d.get('schema')!=SCHEMA or d.get('seal_sha256')!=seal.seal(d):raise ValueError('report_integrity_failed')
    if d.get('test_execution')!='COMPLETED' or set(d.get('suites',{}))!=set(EXPECTED):
        raise ValueError('report_without_complete_suites')
    if set(d)!=set(assess(root,False))|{'created_utc','seal_sha256'}:
        raise ValueError('report_field_mismatch')
    current=assess(root,False)
    for key in current:
        if key in ('suites','test_execution','acceptance'):continue
        if d.get(key)!=current[key]:raise ValueError('source_or_report_changed_'+key)
    if d.get('acceptance')!='OFFLINE_ONLY_WITH_UNPROVEN_RUNTIME_GATES':raise ValueError('false_acceptance')
    if not isinstance(d.get('created_utc'),str) or not d['created_utc']:raise ValueError('bad_timestamp')
    for name in EXPECTED:
        x=d['suites'][name]
        if x.get('tests_run')!=EXPECTED[name] or x.get('status') not in ('PASS','PASS_WITH_KNOWN_SKIP'):
            raise ValueError('invalid_suite_result_'+name)
        if x.get('tests_passed',-1)+x.get('tests_skipped',-1)!=x['tests_run']:
            raise ValueError('inconsistent_counts_'+name)
        if x.get('tests_skipped') and (name!='phase110' or x['tests_skipped']!=1 or x['status']!='PASS_WITH_KNOWN_SKIP'):
            raise ValueError('unexpected_skips_in_report')
        if not x.get('tests_skipped') and x['status']!='PASS':raise ValueError('invalid_suite_status')
    return d
