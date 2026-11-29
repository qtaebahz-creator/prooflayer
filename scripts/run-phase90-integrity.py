#!/usr/bin/env python3
"""Phase90: operator-controlled unique disposable KV + single-follower restart."""
import argparse,json,pathlib,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase90 import integrity as I
from milestones.phase87 import lab as L
DEFAULT=ROOT/'milestones/phase90/local-reports/phase90-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    for action in ('dry-run','run','inspect-key'):
        s=sub.add_parser(action)
        s.add_argument('--lab-dir',required=True)
        if action!='inspect-key':s.add_argument('--target',choices=L.NODES,required=True)
        if action in ('run','inspect-key'):
            s.add_argument('--report',required=True)
            s.add_argument('--ack-disposable',action='store_true')
        if action=='run':
            s.add_argument('--ack-scoped-kv-write',action='store_true')
            s.add_argument('--ack-single-follower-restart',action='store_true')
            s.add_argument('--recovery-wait-seconds',type=int,default=75)
    a=p.parse_args(argv)
    try:
        if a.action=='validate':
            L.validate_compose(L.compose_template('gcr.io/etcd-development/etcd@sha256:'+'1'*64),
                               'gcr.io/etcd-development/etcd@sha256:'+'1'*64)
            result=dict(status='OFFLINE_PASS_RUNTIME_NOT_EXECUTED',**I.policy())
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            with tempfile.TemporaryDirectory() as d:
                lab=pathlib.Path(d)/'lab'
                L.prepare(lab,'gcr.io/etcd-development/etcd@sha256:'+'2'*64)
                result=I.dry_run(lab,'etcd-a')
            result['status']='OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED'
            print('PASS PHASE90_DISPOSABLE_SCOPED_KV_POLICY')
            print('PASS PHASE90_SINGLE_FOLLOWER_RESTART_PLAN')
            print('PASS PHASE90_NO_DOCKER_ACTION_IN_REHEARSE')
        elif a.action=='dry-run':result=I.dry_run(a.lab_dir,a.target)
        elif a.action=='run':
            if not(a.ack_disposable and a.ack_scoped_kv_write and a.ack_single_follower_restart):
                raise ValueError('all_three_operator_acknowledgements_required')
            result=I.trial(a.lab_dir,a.target,a.report,recovery_wait_seconds=a.recovery_wait_seconds)
        else:
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            result=I.inspect_key(a.lab_dir,a.report)
        if a.action in ('validate','rehearse','dry-run'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        print('PHASE90_INTEGRITY_TRIAL: '+result['status'])
        print('PHASE90_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(a.report if a.action in ('run','inspect-key') else DEFAULT))
        return 0
    except Exception as e:
        desc=str(e)[:120] if isinstance(e,ValueError) else type(e).__name__
        print('PHASE90_INTEGRITY_TRIAL: BLOCKED ('+desc+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
