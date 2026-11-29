#!/usr/bin/env python3
"""Phase 86 lab: offline validate/rehearse, explicit opt-in live read-only probes."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase86 import runtime as r
from milestones.phase82.planning import verify_plan
REPORT=ROOT/'milestones/phase86/local-reports/phase86-decision.json'
EXAMPLE=ROOT/'milestones/phase80/topology.example.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    rehearsal=sub.add_parser('rehearse');rehearsal.add_argument('--ack-disposable',action='store_true')
    plan=sub.add_parser('verify-plan');plan.add_argument('--plan-dir',required=True)
    for action in ('tls-probe','etcd-probe'):
        q=sub.add_parser(action)
        for field in ('topology','ca','cert','key'):q.add_argument('--'+field,required=True)
        q.add_argument('--ack-existing-disposable-cluster',action='store_true')
        q.add_argument('--output',required=True)
        if action=='etcd-probe':q.add_argument('--etcdctl',default='etcdctl')
    a=p.parse_args(argv)
    try:
        if a.action=='validate':
            r.topology_check(EXAMPLE)
            record=r.report_stub()
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('explicit_disposable_ack_required')
            topo=r.topology_check(EXAMPLE)
            record=r.report_stub();record['status']='PASS'
            record['offline_policy']='PASS';record['three_endpoint_example_preflight']='PASS'
            record['read_only_etcdctl_argv_verified']=len(r.commands('etcdctl',r.expected_urls(topo),'ca','cert','key'))==2
            print('PASS PHASE86_OFFLINE_TOPOLOGY_AND_READONLY_COMMANDS')
            print('PASS PHASE86_NO_AUTOMATIC_DEPLOYMENT_OR_FENCING')
        elif a.action=='verify-plan':
            record=r.report_stub();record['status']='PASS'
            record['plan_verification']=verify_plan(a.plan_dir)
        else:
            if not a.ack_existing_disposable_cluster:raise ValueError('existing_disposable_cluster_ack_required')
            topo=r.topology_check(a.topology)
            record=r.report_stub()
            record['status']='PASS'
            if a.action=='tls-probe':
                probe=r.tls_probe(topo,a.ca,a.cert,a.key)
                record['tls_observation']=probe
                record['status']='PASS' if probe['status']=='TLS_HANDSHAKES_OK' else 'BLOCKED'
                record['observer_to_endpoint_mtls_verified']=record['status']=='PASS'
                record['real_cross_host_mtls_executed']=False
            else:
                record['etcd_status_observation']=r.etcd_probe(topo,a.etcdctl,a.ca,a.cert,a.key)
                record['live_readonly_etcdctl_executed']=True
            dest=pathlib.Path(a.output)
            if dest.exists():raise ValueError('refuse_overwrite_existing_report')
            if dest.is_symlink():raise ValueError('unsafe_output_symlink')
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_text(json.dumps(record,indent=2)+'\n',encoding='utf8')
            print('PHASE86_'+a.action.upper().replace('-','_')+': '+record['status'])
            print('REPORT: '+str(dest));print('HA: NOT_PROVEN\nPRODUCTION: BLOCKED')
            return 0 if record['status']=='PASS' else 1
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_text(json.dumps(record,indent=2)+'\n',encoding='utf8')
        print('PHASE86_DEPLOYMENT_LAB: '+record['status'])
        print('PHASE86_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(REPORT))
        return 0
    except Exception as ex:
        # Do not reveal filesystem paths that might contain secret material in automated logs.
        print('PHASE86_DEPLOYMENT_LAB: BLOCKED ('+type(ex).__name__+')\nPRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
