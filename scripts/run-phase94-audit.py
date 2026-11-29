#!/usr/bin/env python3
"""Phase 94: offline-only snapshot inventory, retention proposal, recovery audit."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase94 import audit as M
DEFAULT=ROOT/'milestones/phase94'/'local-reports'/'phase94-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    a=sub.add_parser('audit')
    a.add_argument('--phase92-workspace',required=True)
    a.add_argument('--phase93-workspace',required=True)
    a.add_argument('--output',required=True)
    a.add_argument('--ack-sensitive-snapshots',action='store_true')
    v=sub.add_parser('verify-offline');v.add_argument('--report',required=True)
    v.add_argument('--phase92-workspace');v.add_argument('--phase93-workspace')
    args=p.parse_args(argv)
    try:
        if args.action=='validate':result={'status':'OFFLINE_POLICY_PASS_NO_DOCKER_CALLED',**M.policy()}
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            result=M.rehearse()
            print('PASS PHASE94_NO_DELETION_OR_DOCKER')
            print('PASS PHASE94_RETENTION_PROPOSAL_ONLY')
            print('PASS PHASE94_DR_READINESS_FAIL_CLOSED')
        elif args.action=='audit':
            if not args.ack_sensitive_snapshots:raise ValueError('sensitive_snapshot_ack_required')
            result=M.write_report(args.phase92_workspace,args.phase93_workspace,args.output)
        else:result=M.verify_report(args.report,args.phase92_workspace,args.phase93_workspace)
        if args.action in ('validate','rehearse'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        status=result['status'] if args.action!='verify-offline' else 'OFFLINE_AUDIT_REPORT_VERIFIED_NOT_EXTERNAL_ATTESTATION'
        print('PHASE94_AUDIT: '+status)
        print('PHASE94_OFFHOST: NOT_PROVEN')
        print('PHASE94_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(DEFAULT if args.action in ('validate','rehearse') else args.output if args.action=='audit' else args.report))
        return 0
    except Exception as e:
        reason=str(e)[:110] if isinstance(e,ValueError) else type(e).__name__
        print('PHASE94_AUDIT: BLOCKED ('+reason+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
