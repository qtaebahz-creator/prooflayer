#!/usr/bin/env python3
"""Phase85: offline fixture checks, explicit operator-authorized live readonly etcd observations."""
from __future__ import annotations
import argparse,copy,json,os,re,subprocess,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from milestones.phase80 import evidence as e
from milestones.phase85 import baseline as b
REPORT=ROOT/'milestones/phase85/local-reports/phase85-decision.json'
EXAMPLE=ROOT/'milestones/phase80/topology.example.json'

def default_report():return dict(phase=85,scope='operator_invoked_readonly_existing_three_endpoint_etcd_baseline_and_offline_fixture',status='BLOCKED',errors=[],offline_policy='NOT_EXECUTED',local_fixture_only=True,real_hosts_provisioned=False,independent_hosts_proven=False,real_cross_host_mtls_executed=False,real_three_host_quorum_executed=False,real_failure_injection_executed=False,out_of_band_pin_provenance_verified=False,external_fencing_executed=False,promotion_authorized=False,ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def synthetic():
    topo=json.loads(EXAMPLE.read_text(encoding='utf8'));e.validate_manifest(topo)
    now=int(time.time());members=[]
    for i,n in enumerate(topo['members'],1):members.append({'ID':855+i,'name':n['id'],'clientURLs':[f"https://{n['advertise_ip']}:{n['client_port']}"],'peerURLs':[f"https://{n['peer_dns_san']}:{n['peer_port']}"],'isLearner':False})
    claimlist=[];pins={};challenge='a'*32
    for i,n in enumerate(topo['members'],1):
        priv=Ed25519PrivateKey.generate();pins[n['id']]=e.key_pin(priv.public_key())
        endpoint=members[i-1]['clientURLs'][0]
        status=[{'Endpoint':endpoint,'Status':{'header':{'cluster_id':85000,'member_id':855+i,'raft_term':6},'leader':856}}]
        origin=e.sign_claim(e.observation(deployment='phase85lab',host=n['id'],endpoint=endpoint,status=status,member_list={'members':members},now=now),priv)
        wc=b.witness_claim(origin,challenge,{'header':{'cluster_id':85000,'member_id':855+i}},now=now)
        claimlist.append(b.sign_witness(wc,priv))
    result=b.assess_live_baseline(topo,claimlist,pins,challenge=challenge,now=now)
    negatives=0
    def reject(recs,pinmap,ch=challenge):
        nonlocal negatives
        try:b.assess_live_baseline(topo,recs,pinmap,challenge=ch,now=now)
        except (ValueError,TypeError,KeyError):negatives+=1;return
        raise ValueError('unsafe_fixture_accepted')
    altered=copy.deepcopy(claimlist);altered[0]['claim']['challenge']='b'*32;reject(altered,pins)
    altered=copy.deepcopy(claimlist);altered[0]['claim']['linearizable_read_header']['member_id']=999;reject(altered,pins)
    altered=copy.deepcopy(claimlist);altered[0]['signature_hex']='0'*128;reject(altered,pins)
    wrong=dict(pins);wrong['etcd-a']='0'*64;reject(claimlist,wrong)
    reject([claimlist[0],claimlist[0],claimlist[2]],pins)
    return dict(result,source='SYNTHETIC_NO_ETCD_OR_REMOTE_NETWORK',negative_gates_rejected=negatives,actual_network_tested=False)

def _json_output(blob):
    if len(blob)>1024*1024:raise ValueError('etcdctl_output_too_large')
    return json.loads(blob)

def read_only_argv(etcdctl,endpoint,ca,cert,key):
    e.strict_private_endpoint(endpoint)
    common=[etcdctl,'--endpoints='+endpoint,'--cacert='+ca,'--cert='+cert,'--key='+key,'--dial-timeout=5s','--command-timeout=8s','-w','json']
    return [common+['endpoint','status'],common+['member','list'],common+['get','--consistency=l',b.READ_KEY]]

def collect_live(args):
    if not args.ack_existing_disposable_etcd:raise ValueError('existing_disposable_etcd_ack_required')
    topo=json.loads(Path(args.topology).read_text(encoding='utf8'));e.validate_manifest(topo)
    nodes={n['id']:n for n in topo['members']}
    if args.host not in nodes:raise ValueError('unknown_host')
    expected=f"https://{nodes[args.host]['advertise_ip']}:{nodes[args.host]['client_port']}"
    if args.endpoint!=expected:raise ValueError('endpoint_topology_mismatch')
    if not b.CHALLENGE.fullmatch(args.challenge):raise ValueError('fresh_operator_challenge_required')
    for filename in (args.ca,args.cert,args.key,args.signing_key):
        if not Path(filename).is_file():raise ValueError('missing_tls_or_signing_file')
    output=Path(args.output)
    if output.exists():raise ValueError('refuse_overwrite')
    private=e.private_from_pem(Path(args.signing_key).read_bytes())
    commands=read_only_argv(args.etcdctl,args.endpoint,args.ca,args.cert,args.key)
    env={**os.environ,'ETCDCTL_API':'3','HTTP_PROXY':'','HTTPS_PROXY':'','ALL_PROXY':'','http_proxy':'','https_proxy':'','all_proxy':''}
    payload=[]
    for cmd in commands:
        try:p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,env=env,check=False)
        except Exception:raise RuntimeError('readonly_etcdctl_execution_failed')
        if p.returncode:raise RuntimeError('readonly_etcdctl_query_failed')
        try:payload.append(_json_output(p.stdout))
        except Exception:raise RuntimeError('readonly_etcdctl_json_invalid')
    now=int(time.time())
    base=e.observation(deployment=args.deployment,host=args.host,endpoint=args.endpoint,status=payload[0],member_list=payload[1],now=now)
    original=e.sign_claim(base,private)
    c=b.witness_claim(original,args.challenge,payload[2],now=now)
    receipt=b.sign_witness(c,private)
    # No secret material or raw KV response is written, only protocol headers.
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf8') as f:json.dump(receipt,f,indent=2);f.write('\n')
    print('PHASE85_READONLY_LIVE_COLLECTION: PASS\nREPORT: '+str(output)+'\nINDEPENDENT_HOSTS: NOT_PROVEN\nPRODUCTION: BLOCKED')
    return 0

def assess(args):
    if not args.ack_existing_disposable_etcd:raise ValueError('existing_disposable_etcd_ack_required')
    if len(args.receipt)!=3:raise ValueError('three_receipts_required')
    topo=json.loads(Path(args.topology).read_text(encoding='utf8'))
    pins=json.loads(Path(args.pins).read_text(encoding='utf8'))
    rec=[json.loads(Path(x).read_text(encoding='utf8')) for x in args.receipt]
    result=b.assess_live_baseline(topo,rec,pins,challenge=args.challenge)
    out=Path(args.output)
    if out.exists():raise ValueError('refuse_overwrite_assessment')
    out.parent.mkdir(parents=True,exist_ok=True)
    record={'phase':85,'status':'PASS','assessment':result,'source':'OPERATOR_SUPPLIED_SIGNED_LIVE_COLLECTION','independent_hosts_proven':False,'external_fencing_executed':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED'}
    with out.open('x',encoding='utf8') as f:json.dump(record,f,indent=2);f.write('\n')
    print('PHASE85_SIGNED_LIVE_READONLY_ASSESSMENT: PASS\nINDEPENDENT_HOSTS: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(out));return 0

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    c=sub.add_parser('collect-live')
    for v in ('topology','host','endpoint','deployment','ca','cert','key','signing-key','challenge','output'):c.add_argument('--'+v,required=True)
    c.add_argument('--etcdctl',default='etcdctl');c.add_argument('--ack-existing-disposable-etcd',action='store_true')
    a=sub.add_parser('assess-live')
    for v in ('topology','pins','challenge','output'):a.add_argument('--'+v,required=True)
    a.add_argument('--receipt',required=True,action='append');a.add_argument('--ack-existing-disposable-etcd',action='store_true')
    args=p.parse_args(argv)
    if args.action in ('collect-live','assess-live'):
        try:return collect_live(args) if args.action=='collect-live' else assess(args)
        except Exception as ex:
            # No external stderr, secret paths or TLS materials logged.
            print('PHASE85_LIVE_OPERATOR_ACTION: BLOCKED '+type(ex).__name__,file=sys.stderr)
            print('PRODUCTION: BLOCKED',file=sys.stderr);return 1
    report=default_report()
    try:
        e.validate_manifest(json.loads(EXAMPLE.read_text(encoding='utf8')))
        if args.action=='validate':report.update(status='OFFLINE_PASS_RUNTIME_NOT_EXECUTED',offline_policy='PASS')
        elif not args.ack_disposable:raise ValueError('disposable_ack_required')
        else:
            report.update(status='PASS',offline_policy='PASS',fixture_rehearsal=synthetic())
            print('PASS PHASE85_THREE_ENDPOINT_TOPOLOGY_PREFLIGHT')
            print('PASS PHASE85_SYNTHETIC_SIGNED_LINEARIZABLE_READ_WITNESSES')
            print('PASS PHASE85_NEGATIVE_EVIDENCE_GATES')
    except Exception as ex:report['errors'].append(type(ex).__name__+':'+str(ex))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    print('PHASE85_LIVE_BASELINE: '+report['status'])
    print('PHASE85_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(REPORT))
    return 0 if report['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1
if __name__=='__main__':sys.exit(main())
