#!/usr/bin/env python3
"""Phase111 offline integration gates; does not operate Docker or decrypt snapshots."""
import argparse,pathlib,sys
sys.dont_write_bytecode=True
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase111 import acceptance as A

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('validate','accept','verify-report'):
        s=subs.add_parser(cmd)
        s.add_argument('--root',default=str(pathlib.Path(__file__).resolve().parents[1]))
        if cmd=='accept':s.add_argument('--output',required=True)
        if cmd=='verify-report':s.add_argument('--report',required=True)
    a=p.parse_args(argv)
    try:
        if a.cmd=='validate':v=A.assess(a.root,True)
        elif a.cmd=='accept':v=A.report(a.root,a.output)
        else:v=A.verify(a.root,a.report)
        for name,one in v['suites'].items():
            print('PHASE111_'+name.upper()+'_TESTS: '+str(one['tests_passed'])+'/'+str(one['tests_run'])+' PASS; SKIPPED='+str(one['tests_skipped']))
        print('PHASE111_OFFLINE_INTEGRATION: PASS_WITH_LIMITATIONS')
        print('PHASE111_RUNTIME_E2E: NOT_PROVEN')
        print('PHASE111_INDEPENDENT_HA: NOT_PROVEN')
        print('PHASE111_ACCEPTANCE: OFFLINE_ONLY')
        print('PRODUCTION: BLOCKED')
        return 0
    except (OSError,ValueError,KeyError,TypeError) as e:
        print('PHASE111: BLOCKED ('+str(e)+')');print('PRODUCTION: BLOCKED');return 2
if __name__=='__main__':sys.exit(main())
