#!/usr/bin/env python3
"""Phase84 no deployment: offline baseline and offline signed-receipt assessment."""
from __future__ import annotations
import argparse,copy,json,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from milestones.phase80 import evidence as e
from milestones.phase84.baseline import assess_baseline,expect_rejection
REPORT=ROOT/'milestones/phase84/local-reports/phase84-decision.json'
TOPO=ROOT/'milestones/phase80/topology.example.json'

def base():return dict(phase=84,scope='offline_signed_baseline_assessment_and_optional_operator_collected_existing_etcd_evidence',status='BLOCKED',errors=[],real_hosts_provisioned=False,real_cross_host_mtls_executed=False,real_three_host_quorum_executed=False,independent_hosts_proven=False,independent_fault_domains_proven=False,real_failure_injection_executed=False,external_fencing_executed=False,promotion_authorized=False,ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def make_fixture(topo,now):
    members=[]
    for i,n in enumerate(topo['members'],1):
        members.append({'ID':500+i,'name':n['id'],'clientURLs':['https://'+n['advertise_ip']+':'+str(n['client_port'])], 'peerURLs':['https://'+n['peer_dns_san']+':'+str(n['peer_port'])],'isLearner':False})
    rec=[];pins={}
    for i,n in enumerate(topo['members'],1):
        k=Ed25519PrivateKey.generate();pins[n['id']]=e.key_pin(k.public_key())
        endpoint=members[i-1]['clientURLs'][0]
        st=[{'Endpoint':endpoint,'Status':{'header':{'cluster_id':9001,'member_id':500+i,'raft_term':8},'leader':501}}]
        claim=e.observation(deployment='phase84lab',host=n['id'],endpoint=endpoint,status=st,member_list={'members':members},now=now+i-1)
        rec.append(e.sign_claim(claim,k))
    return rec,pins

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate');r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    a=sub.add_parser('assess-live');a.add_argument('--topology',required=True);a.add_argument('--pins',required=True);a.add_argument('--receipt',required=True,action='append');a.add_argument('--ack-existing-disposable-cluster',action='store_true')
    args=p.parse_args(argv);report=base()
    try:
        topo=json.loads(TOPO.read_text(encoding='utf8'));e.validate_manifest(topo)
        if args.action=='validate':report.update(status='OFFLINE_PASS_RUNTIME_NOT_EXECUTED',offline_policy='PASS')
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            now=int(time.time());receipts,pins=make_fixture(topo,now)
            result=assess_baseline(topo,receipts,pins,now=now)
            count=0
            bad=copy.deepcopy(receipts);bad[0]['claim']['leader_id']=502
            if expect_rejection(topo,bad,pins,now=now):count+=1
            bad=copy.deepcopy(receipts);bad[0]['claim']['observed_at']-=120
            if expect_rejection(topo,bad,pins,now=now):count+=1
            bad=copy.deepcopy(receipts);bad[0]['claim']['raft_term']=9
            if expect_rejection(topo,bad,pins,now=now):count+=1
            badpins=dict(pins);badpins['etcd-a']='0'*64
            if expect_rejection(topo,receipts,badpins,now=now):count+=1
            if count!=4:raise ValueError('negative_gate_failed')
            report['rehearsal']=dict(result,source='SYNTHETIC_FIXTURE_NO_ETCD_STARTED',negative_gates_rejected=count,actual_network_tested=False)
            report.update(status='PASS',offline_policy='PASS')
            print('PASS PHASE84_TOPOLOGY_PREFLIGHT')
            print('PASS PHASE84_SYNTHETIC_THREE_SIGNED_BASELINE_RECEIPTS')
            print('PASS PHASE84_NEGATIVE_EVIDENCE_GATES')
        else:
            if not args.ack_existing_disposable_cluster:raise ValueError('existing_disposable_cluster_ack_required')
            if len(args.receipt)!=3:raise ValueError('exactly_three_receipts_required')
            topo=json.loads(Path(args.topology).read_text(encoding='utf8'))
            pins=json.loads(Path(args.pins).read_text(encoding='utf8'))
            records=[json.loads(Path(f).read_text(encoding='utf8')) for f in args.receipt]
            result=assess_baseline(topo,records,pins)
            report.update(status='PASS',operator_supplied_signed_baseline=result)
            print('PASS PHASE84_OPERATOR_SUPPLIED_SIGNED_BASELINE_RECONCILED')
    except Exception as ex:
        # No errors from TLS subprocess forwarded; this CLI never runs etcdctl or exposes keys.
        report['errors'].append(type(ex).__name__+':'+str(ex))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    print('PHASE84_BASELINE_PREFLIGHT: '+report['status'])
    print('PHASE84_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(REPORT))
    return 0 if report['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1
if __name__=='__main__':sys.exit(main())
