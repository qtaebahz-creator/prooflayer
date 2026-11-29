#!/usr/bin/env python3
"""Phase92 disposable etcd snapshot and isolated restore, never production DR."""
import argparse,json,pathlib,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase92 import restore as R
DEFAULT=ROOT/'milestones/phase92/local-reports/phase92-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    x=sub.add_parser('rehearse');x.add_argument('--ack-disposable',action='store_true')
    for action in ('snapshot','restore','verify-live'):
        q=sub.add_parser(action)
        q.add_argument('--workspace',required=True)
        q.add_argument('--ack-disposable',action='store_true')
        if action=='snapshot':
            q.add_argument('--lab-dir',required=True)
            q.add_argument('--phase90-report',required=True)
            q.add_argument('--phase91-baseline',required=True)
            q.add_argument('--phase91-followup',required=True)
            q.add_argument('--ack-readonly-live',action='store_true')
            q.add_argument('--ack-sensitive-snapshot',action='store_true')
        if action=='restore':q.add_argument('--ack-isolated-restore',action='store_true')
        if action=='verify-live':q.add_argument('--ack-readonly-live',action='store_true')
    args=p.parse_args(argv)
    try:
        if args.action=='validate':result={'status':'OFFLINE_POLICY_PASS_NO_DOCKER_CALLED',**R.policy()}
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            report=R.dry_run()
            assert 'stop' not in str(report['stages'])
            print('PASS PHASE92_SOURCE_PRESERVATION_AND_NO_STOP_POLICY')
            print('PASS PHASE92_ISOLATED_RESTORE_PLAN')
            print('PASS PHASE92_NO_DOCKER_IN_OFFLINE_REHEARSAL')
            result={'status':'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',**R.policy()}
        elif args.action=='snapshot':
            if not(args.ack_disposable and args.ack_readonly_live and args.ack_sensitive_snapshot):
                raise ValueError('three_operator_acknowledgements_required')
            result=R.snapshot(args.lab_dir,args.phase90_report,args.phase91_baseline,
                              args.phase91_followup,args.workspace)
            result['status']='LIVE_SNAPSHOT_CAPTURED_AND_CHECKED'
        elif args.action=='restore':
            if not(args.ack_disposable and args.ack_isolated_restore):
                raise ValueError('two_operator_acknowledgements_required')
            result=R.restore(args.workspace)
            result['status']='ISOLATED_RESTORED_CONTAINER_STARTED_NOT_YET_VERIFIED'
        elif args.action=='verify-live':
            if not(args.ack_disposable and args.ack_readonly_live):
                raise ValueError('two_operator_acknowledgements_required')
            result=R.verify_live(args.workspace)
            result['status']='ISOLATED_RESTORED_TEST_KEY_VERIFIED_LIVE'
        if args.action in ('validate','rehearse'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('PHASE92_RESTORE: '+result['status'])
        print('PHASE92_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(DEFAULT if args.action in ('validate','rehearse') else pathlib.Path(args.workspace)))
        return 0
    except Exception as e:
        err=str(e)[:110] if isinstance(e,ValueError) else type(e).__name__
        print('PHASE92_RESTORE: BLOCKED ('+err+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
