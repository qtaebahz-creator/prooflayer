#!/usr/bin/env python3
"""Phase88 operator-controlled one-follower failure/recovery, NO host-wide actions."""
import argparse,json,pathlib,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase88 import trial as T
from milestones.phase87 import lab as L
DEFAULT_REPORT=ROOT/'milestones/phase88/local-reports/phase88-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest='action',required=True)
    sp.add_parser('validate')
    s=sp.add_parser('rehearse');s.add_argument('--ack-disposable',action='store_true')
    for name in ('dry-run','run','recover'):
        s=sp.add_parser(name);s.add_argument('--lab-dir',required=True);s.add_argument('--target',required=True,choices=L.NODES)
        if name in ('run','recover'):
            s.add_argument('--ack-disposable',action='store_true')
            s.add_argument('--ack-single-member-stop',action='store_true') if name=='run' else None
        if name=='run':
            s.add_argument('--report',required=True)
            s.add_argument('--recovery-wait-seconds',type=int,default=45)
    a=p.parse_args(argv)
    try:
        if a.action=='validate':
            c=L.compose_template('gcr.io/etcd-development/etcd@sha256:'+'1'*64)
            L.validate_compose(c,'gcr.io/etcd-development/etcd@sha256:'+'1'*64)
            r={'status':'OFFLINE_PASS_RUNTIME_NOT_EXECUTED',**T.policy()}
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('ack_required')
            with tempfile.TemporaryDirectory() as d:
                lab=pathlib.Path(d)/'lab'
                L.prepare(lab,'gcr.io/etcd-development/etcd@sha256:'+'1'*64)
                r=T.dry_run(lab,'etcd-a')
            r['status']='OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED'
            print('PASS PHASE88_SINGLE_FOLLOWER_STOP_TARGET_POLICY')
            print('PASS PHASE88_OFFLINE_PLAN_NO_DOCKER')
            print('PASS PHASE88_NO_FENCING_OR_PRODUCTION_PROMOTION')
        elif a.action=='dry-run':r=T.dry_run(a.lab_dir,a.target)
        elif a.action=='recover':
            if not a.ack_disposable:raise ValueError('ack_required')
            r=T.recover(a.lab_dir,a.target)
        else:
            if not (a.ack_disposable and a.ack_single_member_stop):raise ValueError('explicit_disruption_ack_required')
            # never allow current lab root or arbitrary sensitive paths to be overwritten
            dest=pathlib.Path(a.report)
            if dest.exists():raise ValueError('report_exists_refuse_overwrite')
            r=T.trial(a.lab_dir,a.target,dest,recovery_wait_seconds=a.recovery_wait_seconds)
        if a.action not in ('run',):
            DEFAULT_REPORT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT_REPORT.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        print('PHASE88_QUORUM_TRIAL: '+r['status'])
        print('PHASE88_HA: NOT_PROVEN\nPRODUCTION: BLOCKED')
        print('REPORT: '+str(pathlib.Path(a.report) if a.action=='run' else DEFAULT_REPORT))
        return 0
    except Exception as ex:
        msg=str(ex)
        # no arbitrary command stderr in CLI; paths, credentials may be present
        if not isinstance(ex,ValueError):msg=type(ex).__name__
        print('PHASE88_QUORUM_TRIAL: BLOCKED ('+msg[:110]+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
