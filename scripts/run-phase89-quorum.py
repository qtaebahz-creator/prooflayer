#!/usr/bin/env python3
"""Phase89 lab-only majority-loss and recovery. Requires explicit disruption approval."""
import argparse,json,pathlib,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase89 import majority as M
from milestones.phase87 import lab as L
DEFAULT=ROOT/'milestones/phase89/local-reports/phase89-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest='action',required=True)
    sp.add_parser('validate')
    s=sp.add_parser('rehearse');s.add_argument('--ack-disposable',action='store_true')
    for action in ('dry-run','run','recover'):
        s=sp.add_parser(action)
        s.add_argument('--lab-dir',required=True)
        s.add_argument('--targets',nargs=2,choices=L.NODES,required=True)
        if action in ('run','recover'):
            s.add_argument('--ack-disposable',action='store_true')
        if action=='run':
            s.add_argument('--ack-majority-loss',action='store_true')
            s.add_argument('--report',required=True)
            s.add_argument('--recovery-wait-seconds',type=int,default=75)
    a=p.parse_args(argv)
    try:
        if a.action=='validate':
            image='gcr.io/etcd-development/etcd@sha256:'+'1'*64
            L.validate_compose(L.compose_template(image),image)
            result=dict(status='OFFLINE_PASS_RUNTIME_NOT_EXECUTED',**M.policy())
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            with tempfile.TemporaryDirectory() as d:
                path=pathlib.Path(d)/'lab'
                L.prepare(path,'gcr.io/etcd-development/etcd@sha256:'+'2'*64)
                result=M.dry_run(path,['etcd-a','etcd-b'])
            result['status']='OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED'
            print('PASS PHASE89_TWO_FOLLOWER_SCOPE_AND_IDENTITY_POLICY')
            print('PASS PHASE89_NO_AUTOMATIC_DOCKER_ACTIONS')
            print('PASS PHASE89_NO_FENCING_OR_PRODUCTION_CLAIM')
        elif a.action=='dry-run':result=M.dry_run(a.lab_dir,a.targets)
        elif a.action=='recover':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            result=M.recover(a.lab_dir,a.targets)
        else:
            if not (a.ack_disposable and a.ack_majority_loss):
                raise ValueError('explicit_majority_loss_ack_required')
            result=M.trial(a.lab_dir,a.targets,a.report,recovery_wait_seconds=a.recovery_wait_seconds)
        if a.action!='run':
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        print('PHASE89_QUORUM_TRIAL: '+result['status'])
        print('PHASE89_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(a.report if a.action=='run' else DEFAULT))
        return 0
    except Exception as ex:
        # Sanitize untrusted runtime stderr and paths.
        desc=str(ex)[:120] if isinstance(ex,ValueError) else type(ex).__name__
        print('PHASE89_QUORUM_TRIAL: BLOCKED ('+desc+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
