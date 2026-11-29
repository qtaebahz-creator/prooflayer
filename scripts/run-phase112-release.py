#!/usr/bin/env python3
"""Phase112 offline audit. Does not run Docker, decrypt, modify existing data, or certify production."""
import argparse,pathlib,sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase112 import audit as A

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    for command in ('validate','audit','verify-report'):
        x=sub.add_parser(command)
        x.add_argument('--root',default=str(pathlib.Path(__file__).resolve().parents[1]))
        x.add_argument('--phase111-report',default=None)
        if command=='audit':x.add_argument('--output',required=True)
        if command=='verify-report':x.add_argument('--report',required=True)
    x=p.parse_args(argv)
    try:
        if x.cmd=='validate':a=A.audit(x.root,x.phase111_report)
        elif x.cmd=='audit':a=A.create_report(x.root,x.output,x.phase111_report)
        else:a=A.verify_report(x.root,x.report,x.phase111_report)
        print('PHASE112_OFFLINE_RELEASE_AUDIT: PASS_WITH_OPEN_GATES')
        print('PHASE112_PRIOR_ACCEPTANCE_REPORT: '+a['prior_acceptance_report'])
        print('PHASE112_PRODUCTION_GATES_NOT_PROVEN: '+str(a['gate_count']))
        print('PHASE112_RUNTIME_E2E: NOT_PROVEN')
        print('PHASE112_INDEPENDENT_HA_DR: NOT_PROVEN')
        print('PHASE112_PRODUCTION_DECISION: BLOCKED')
        return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print('PHASE112: BLOCKED ('+str(e)+')')
        print('PRODUCTION: BLOCKED')
        return 2
if __name__=='__main__':sys.exit(main())
