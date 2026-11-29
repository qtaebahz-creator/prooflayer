#!/usr/bin/env python3
"""Phase87: prepare/start/observe isolated single-Docker-host disposable etcd lab."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase87 import lab as L
REPORT=ROOT/'milestones/phase87/local-reports/phase87-decision.json'
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    t=sub.add_parser('rehearse');t.add_argument('--ack-disposable',action='store_true')
    s=sub.add_parser('prepare');s.add_argument('--lab-dir',required=True);s.add_argument('--image',required=True);s.add_argument('--ack-disposable',action='store_true')
    for cmd in ('verify','start','observe'):
        s=sub.add_parser(cmd);s.add_argument('--lab-dir',required=True)
        if cmd in ('start','observe'):s.add_argument('--ack-disposable',action='store_true')
    s=sub.add_parser('repair-existing');s.add_argument('--lab-dir',required=True);s.add_argument('--ack-disposable',action='store_true');s.add_argument('--apply',action='store_true')
    a=p.parse_args(argv)
    try:
        if a.action=='validate':
            L.validate_compose(L.compose_template('gcr.io/etcd-development/etcd@sha256:'+'a'*64),'gcr.io/etcd-development/etcd@sha256:'+'a'*64)
            r={'status':'OFFLINE_PASS_RUNTIME_NOT_EXECUTED',**L.safety()}
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('ack_required')
            import tempfile
            with tempfile.TemporaryDirectory() as d:
                lab=pathlib.Path(d)/'lab'
                L.prepare(lab,'gcr.io/etcd-development/etcd@sha256:'+'a'*64)
                L.verify(lab,True)
                obj=json.loads((lab/'compose.phase87.json').read_text())
                if set(obj['services'])!=set(L.NODES) or not obj['networks']['p87-internal']['internal']:raise ValueError('unsafe_compose')
            r={'status':'PASS','synthetic_local_preparation':True,'real_docker_started':False,**L.safety()}
            print('PASS PHASE87_DISPOSABLE_THREE_MEMBER_COMPOSE_GENERATION')
            print('PASS PHASE87_LOCAL_MTLS_KEY_AND_CERTIFICATE_PREFLIGHT')
            print('PASS PHASE87_NO_HOST_PORTS_OR_AUTOMATIC_DOCKER_START')
        elif a.action=='prepare':
            if not a.ack_disposable:raise ValueError('ack_required')
            r=L.prepare(a.lab_dir,a.image)
            print('PHASE87_LAB_PREPARED: '+str(a.lab_dir))
            print('DO NOT SHARE LAB TLS PRIVATE KEYS')
        elif a.action=='verify':r=L.verify(a.lab_dir)
        elif a.action=='repair-existing':
            if a.apply and not a.ack_disposable:raise ValueError('ack_required_to_modify_lab_plan')
            r=L.repair_existing(a.lab_dir,apply=a.apply)
        elif a.action=='start':
            if not a.ack_disposable:raise ValueError('ack_required')
            r=L.start(a.lab_dir)
        else:
            if not a.ack_disposable:raise ValueError('ack_required')
            r=L.observe(a.lab_dir)
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
        print('PHASE87_DEPLOYMENT_LAB: '+r.get('status','PASS'))
        print('PHASE87_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(REPORT))
        return 0
    except Exception as ex:
        if isinstance(ex,L.DockerCommandError):
            print('PHASE87_DEPLOYMENT_LAB: BLOCKED ('+str(ex)+')',file=sys.stderr)
        elif isinstance(ex,ValueError):
            print('PHASE87_DEPLOYMENT_LAB: BLOCKED ('+str(ex)[:160]+')',file=sys.stderr)
        else:
            print('PHASE87_DEPLOYMENT_LAB: BLOCKED ('+type(ex).__name__+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
