#!/usr/bin/env python3
"""Phase 83: safe offline preflight and explicit read-only etcd health observation."""
from __future__ import annotations
import argparse,json,sys,tempfile,os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from milestones.phase82 import planning
from milestones.phase83 import readiness
from scripts.phase83_fixture import build_lab_fixture
REPORT=ROOT/'milestones/phase83/local-reports/phase83-decision.json'
TOPO=ROOT/'milestones/phase80/topology.example.json'
IMAGE='example.invalid/etcd@sha256:'+'1'*64

def decision():return {'phase':83,'scope':'offline_three_host_deployment_artifact_and_optional_operator_invoked_readonly_etcd_observation','status':'BLOCKED','errors':[],'real_hosts_provisioned':False,'independent_hosts_proven':False,'real_cross_host_mtls_executed':False,'real_three_host_quorum_executed':False,'real_failure_injection_executed':False,'external_fencing_executed':False,'promotion_authorized':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED','production_ready':False}
def write(r):
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    print('PHASE83_DEPLOYMENT_PREFLIGHT: '+r['status'])
    print('PHASE83_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(REPORT))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    sub.add_parser('rehearse').add_argument('--ack-disposable',action='store_true')
    host=sub.add_parser('inspect-host')
    for flag in ('plan-dir','node','tls-dir','data-dir'):host.add_argument('--'+flag,required=True)
    host.add_argument('--ack-lab-only',action='store_true')
    live=sub.add_parser('observe-live')
    for flag in ('endpoint','cacert','cert','key'):live.add_argument('--'+flag,required=True)
    live.add_argument('--ack-existing-disposable-etcd',action='store_true')
    a=parser.parse_args(argv);r=decision()
    try:
        topo=json.loads(TOPO.read_text(encoding='utf-8'))
        planning.preflight(topo,IMAGE,'phase83-disposable')
        if a.action=='validate':
            r['offline_policy']='PASS';r['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            with tempfile.TemporaryDirectory(prefix='prooflayer-phase83-') as tmp:
                d=Path(tmp);p=d/'plan'
                planning.build_plan(p,topo,IMAGE,'phase83-disposable')
                if planning.verify_plan(p)['status']!='OFFLINE_PLAN_INTEGRITY_PASS':raise ValueError('plan_invalid')
                tls=d/'tls';data=d/'data';data.mkdir()
                build_lab_fixture(tls,topo,'etcd-a')
                result=readiness.inspect_host(p,'etcd-a',tls,data)
                if result['status']!='LOCAL_HOST_PREFLIGHT_PASS':raise ValueError('host_preflight_invalid')
                # Deliberate wrong server certificate pin / SAN negative coverage in unit tests.
                m=json.loads((p/'manifest.json').read_text())
                m['image']='evil.invalid/etcd@sha256:'+'2'*64
                (p/'manifest.json').write_text(json.dumps(m))
                try:planning.verify_plan(p)
                except ValueError:r['tampered_plan_rejected']=True
                else:raise ValueError('tampered_plan_accepted')
            r['local_fixture_preflight']=result
            r['offline_policy']='PASS';r['status']='PASS'
            print('PASS PHASE83_THREE_HOST_DEPLOYMENT_BLUEPRINT')
            print('PASS PHASE83_LOCAL_MTLS_CERTIFICATE_AND_EMPTY_DATA_PREFLIGHT')
            print('PASS PHASE83_TAMPER_REJECTION')
        elif a.action=='inspect-host':
            if not a.ack_lab_only:raise ValueError('lab_only_ack_required')
            r['host_preflight']=readiness.inspect_host(a.plan_dir,a.node,a.tls_dir,a.data_dir)
            r['status']='PASS';print('PASS PHASE83_LOCAL_HOST_INSPECTED_NOT_DEPLOYED')
        elif a.action=='observe-live':
            if not a.ack_existing_disposable_etcd:raise ValueError('existing_disposable_etcd_ack_required')
            r['read_only_observation']=readiness.read_only_observation(a.endpoint,a.cacert,a.cert,a.key)
            r['status']='PASS';print('PASS PHASE83_EXISTING_ETCD_READONLY_OBSERVED')
    except Exception as e:r['errors'].append(type(e).__name__+':'+str(e))
    write(r)
    return 0 if r['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1
if __name__=='__main__':sys.exit(main())
