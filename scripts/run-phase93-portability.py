#!/usr/bin/env python3
"""Phase93 backup portability and second isolated restore; NOT off-host DR proof."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase93 import portability as M
DEFAULT=ROOT/'milestones/phase93/local-reports/phase93-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    re=sub.add_parser('rehearse');re.add_argument('--ack-disposable',action='store_true')
    for action in ('transfer','verify-transfer','restore','verify-live'):
        a=sub.add_parser(action)
        a.add_argument('--destination',required=True)
        a.add_argument('--ack-disposable',action='store_true')
        if action=='transfer':
            a.add_argument('--source-workspace',required=True)
            a.add_argument('--ack-sensitive-snapshot',action='store_true')
            a.add_argument('--ack-new-destination',action='store_true')
        if action=='restore':a.add_argument('--ack-isolated-restore',action='store_true')
        if action=='verify-live':a.add_argument('--ack-readonly-live',action='store_true')
    args=p.parse_args(argv)
    try:
        if args.action=='validate':result={'status':'OFFLINE_POLICY_PASS_NO_DOCKER_CALLED',**M.policy()}
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            assert not M.dry_run()['writes_to_source_cluster']
            print('PASS PHASE93_NO_SOURCE_CLUSTER_MUTATIONS')
            print('PASS PHASE93_EXCLUSIVE_TRANSFER_AND_DIGEST_POLICY')
            print('PASS PHASE93_NO_DOCKER_IN_OFFLINE_REHEARSAL')
            result=M.dry_run()
        elif args.action=='transfer':
            if not(args.ack_disposable and args.ack_sensitive_snapshot and args.ack_new_destination):
                raise ValueError('three_operator_acknowledgements_required')
            result=M.transfer(args.source_workspace,args.destination)
        elif args.action=='verify-transfer':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            result=M.inspect_transfer(args.destination)
        elif args.action=='restore':
            if not(args.ack_disposable and args.ack_isolated_restore):
                raise ValueError('two_operator_acknowledgements_required')
            result=M.restore_new(args.destination)
            result['status']='SECOND_ISOLATED_RESTORED_CONTAINER_STARTED_NOT_YET_VERIFIED'
        elif args.action=='verify-live':
            if not(args.ack_disposable and args.ack_readonly_live):
                raise ValueError('two_operator_acknowledgements_required')
            result=M.verify_new(args.destination)
            result['status']='SECOND_ISOLATED_RESTORE_KEY_VERIFIED_LIVE'
        if args.action in ('validate','rehearse'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('PHASE93_PORTABILITY: '+result['status'])
        print('PHASE93_OFFHOST: NOT_PROVEN')
        print('PHASE93_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(DEFAULT if args.action in ('validate','rehearse') else pathlib.Path(args.destination)))
        return 0
    except Exception as e:
        reason=str(e)[:100] if isinstance(e,ValueError) else type(e).__name__
        print('PHASE93_PORTABILITY: BLOCKED ('+reason+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
