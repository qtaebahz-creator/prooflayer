#!/usr/bin/env python3
"""Offline security + HA readiness review. No Docker, network, or disk changes except explicit new report."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase110 import readiness as A

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    for name in ('validate','inventory','verify-report'):
        s=sub.add_parser(name)
        s.add_argument('--root',default=str(pathlib.Path(__file__).resolve().parents[1]))
        if name=='inventory':s.add_argument('--output',required=True)
        if name=='verify-report':s.add_argument('--report',required=True)
    args=p.parse_args(argv)
    try:
        if args.command=='validate':r=A.assess(args.root)
        elif args.command=='inventory':r=A.create_report(args.root,args.output)
        else:r=A.verify_report(args.root,args.report)
        print('PHASE110_STATIC_POLICY: '+r['offline_static_policy'])
        print('PHASE110_EVIDENCE_GATES_NOT_PROVEN: '+str(len(r['production_gates'])))
        print('PHASE110_HA_RUNTIME: NOT_PROVEN')
        print('PHASE110_SECURITY_HA_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0 if r['offline_static_policy']=='PASS' else 2
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('PHASE110: BLOCKED ('+str(exc)+')')
        print('PRODUCTION: BLOCKED')
        return 2
if __name__=='__main__':sys.exit(main())
