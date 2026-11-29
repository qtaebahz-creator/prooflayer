#!/usr/bin/env python3
"""Phase109 scoped disaster recovery measurement and readiness gate."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase109 import assessment as A

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='cmd',required=True)
    subs.add_parser('validate');subs.add_parser('rehearse')
    for cmd in ('prepare','inspect','assess','verify-report','exercise'):
        s=subs.add_parser(cmd)
        s.add_argument('--package',required=True)
        s.add_argument('--trusted-manifest-sha256',required=True)
        if cmd!='prepare':s.add_argument('--plan',required=True)
        if cmd in ('assess','verify-report','exercise'):s.add_argument('--recovery-workspace',required=True)
        if cmd in ('prepare','assess','exercise'):s.add_argument('--output',required=True)
        if cmd=='verify-report':s.add_argument('--report',required=True)
        if cmd=='prepare':
            s.add_argument('--drill-id',required=True)
            s.add_argument('--scoped-budget-seconds',required=True,type=float)
            s.add_argument('--proposed-rpo-seconds',required=True,type=float)
        if cmd=='exercise':
            s.add_argument('--observer-label',required=True)
            for flag in ('ack-disposable','ack-isolated-docker','ack-sensitive-snapshot',
                         'ack-verified-encrypted-workspace','ack-no-auto-cleanup'):
                s.add_argument('--'+flag,action='store_true')
    a=p.parse_args(argv)
    try:
        if a.cmd=='validate':status='OFFLINE_POLICY_PASS_NO_DOCKER'
        elif a.cmd=='rehearse':status='OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
        elif a.cmd=='prepare':
            A.create_plan(a.package,a.trusted_manifest_sha256,a.output,a.drill_id,a.scoped_budget_seconds,a.proposed_rpo_seconds)
            status='SCOPED_OBJECTIVE_PLAN_CREATED_NOT_PRODUCTION_APPROVED'
        elif a.cmd=='inspect':
            A.check_plan(a.package,a.trusted_manifest_sha256,a.plan)
            status='PINNED_PLAN_AND_CIPHERTEXT_CONTEXT_INSPECTED_NO_DOCKER'
        elif a.cmd=='assess':
            A.assess(a.package,a.trusted_manifest_sha256,a.plan,a.recovery_workspace,a.output)
            status=A.STATUS
        elif a.cmd=='verify-report':
            A.verify_report(a.package,a.trusted_manifest_sha256,a.plan,a.recovery_workspace,a.report)
            status='PHASE109_SCOPED_REPORT_REVERIFIED_PRODUCTION_DR_BLOCKED'
        else:
            if not all(getattr(a,'ack_'+flag) for flag in (
                'disposable','isolated_docker','sensitive_snapshot','verified_encrypted_workspace','no_auto_cleanup')):
                raise ValueError('all_five_explicit_safety_acknowledgments_required')
            r=A.exercise(a.package,a.trusted_manifest_sha256,a.plan,a.recovery_workspace,a.output,
                a.observer_label,getpass.getpass('Phase107 encryption passphrase: '))
            print('PHASE109_SCOPED_SECONDS: '+str(r['lab_decrypt_restore_verify_seconds']))
            print('PHASE109_LAB_BUDGET: '+r['lab_budget_indicator'])
            status=r['status']
        print('PHASE109_DR: '+status)
        print('PHASE109_INDEPENDENT_HOST: NOT_PROVEN')
        print('PHASE109_PRODUCTION_RTO_RPO: NOT_PROVEN')
        print('PHASE109_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('PHASE109_DR: BLOCKED ('+str(exc)+')')
        print('PRODUCTION: BLOCKED')
        return 2
if __name__=='__main__':sys.exit(main())
