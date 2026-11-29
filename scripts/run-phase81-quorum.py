#!/usr/bin/env python3
"""Phase 81: no automatic fault injection; signed READ-ONLY observations only."""
from __future__ import annotations
import argparse,json,os,re,subprocess,sys,time,secrets
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase81 import evidence as e
from milestones.phase80.evidence import _status,private_from_pem
REPORT=ROOT/'milestones/phase81/local-reports/phase81-decision.json'
TOPOLOGY=ROOT/'milestones/phase80/topology.example.json'
UNAVAILABLE_MARKERS=('connection refused','connection reset','context deadline exceeded','deadline exceeded','no route to host','network is unreachable','transport is closing','no leader','unhealthy cluster','request timed out','etcdserver: timeout','etcdserver: no leader','etcdserver: leader changed','rpc error: code = unavailable')
DENIED_MARKERS=('permission denied','authentication','unauthenticated','certificate','x509:','tls:','access denied','forbidden','invalid token')

def base():
    return dict(phase=81,scope='staged_signed_readonly_quorum_observation_preparation',status='BLOCKED',errors=[],
       local_fixture_only=True,real_cross_host_quorum_executed=False,real_fault_injection_executed=False,
       independent_physical_hosts_proven=False,independent_fault_domains_proven=False,
       out_of_band_pin_provenance_verified=False,external_fencing_executed=False,promotion_authorized=False,
       ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def write_report(report):
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')

def obs(topo,stage,observer,run_id,challenge,at):
    nodes=topo['members'];items=[]
    for i,n in enumerate(nodes):
        # Fixture only: never conflate simulated responses with etcd traffic.
        responder= i < (3 if stage in ('baseline','restored') else (2 if stage=='one_member_unreachable' else 1))
        can_read = responder and stage!='two_members_unreachable'
        items.append({'host':n['id'],'endpoint':f"https://{n['advertise_ip']}:{n['client_port']}",
            'status':e.SUCCESS if responder else e.FAIL,'linearizable_read':e.SUCCESS if can_read else e.FAIL,
            'member_id':101+i if responder else None,'cluster_id':987654 if responder else None,
            'leader_id':101 if responder else None,
            'detail':'OK' if can_read else ('NO_QUORUM_RESPONSE' if responder else 'NETWORK_OR_QUORUM_UNAVAILABLE')})
    return e.claim(stage=stage,observer=observer,run_id=run_id,challenge=challenge,observations=items,
          topology=topo,at=at,source='fixture')

def rehearsal():
    topology=json.loads(TOPOLOGY.read_text(encoding='utf-8'))
    e.validate_manifest(topology)
    now=int(time.time());run_id='phase81fixture'+secrets.token_hex(8);challenge=secrets.token_hex(32)
    keys={h:Ed25519PrivateKey.generate() for h in e.HOSTS}
    pins={h:e.pin_for_pub(k.public_key()) for h,k in keys.items()}
    receipts=[e.sign(obs(topology,stage,host,run_id,challenge,now+j),keys[host])
       for j,stage in enumerate(e.STAGES) for host in e.HOSTS]
    result=e.assess(topology,receipts,pins,now=now+4)
    negatives=0
    def reject(candidate,pinmap=pins):
        nonlocal negatives
        try:e.assess(topology,candidate,pinmap,now=now+4)
        except ValueError:negatives+=1;return
        raise RuntimeError('unsafe_claim_accepted')
    mixed=json.loads(json.dumps(receipts));mixed[0]['claim']['observations'][0]['cluster_id']=7;reject(mixed)
    wrong=dict(pins);wrong['etcd-a']='0'*64;reject(receipts,wrong)
    duplicate=list(receipts);duplicate[0]=duplicate[1];reject(duplicate)
    fake=json.loads(json.dumps(receipts));fake[8]['claim']['observations'][0]['linearizable_read']='RESPONDED';fake[8]=e.sign(fake[8]['claim'],keys['etcd-c']);reject(fake)
    altered=json.loads(json.dumps(receipts));altered[0]['claim']['production']='READY';altered[0]=e.sign(altered[0]['claim'],keys['etcd-a']);reject(altered)
    return dict(result,fixture='DISPOSABLE_SYNTHETIC_NO_ETCD_OR_NETWORK',negative_gates_passed=negatives)

def _run_readonly(etcdctl,endpoint,certs,subcmd):
    common=[etcdctl,'--endpoints='+endpoint,'--cacert='+str(certs[0]),'--cert='+str(certs[1]),'--key='+str(certs[2]),
        '--dial-timeout=3s','--command-timeout=5s','-w','json']
    env={**os.environ,'ETCDCTL_API':'3','HTTP_PROXY':'','HTTPS_PROXY':'','ALL_PROXY':'','http_proxy':'','https_proxy':'','all_proxy':''}
    try:p=subprocess.run(common+subcmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,env=env)
    except subprocess.TimeoutExpired:return None,'UNAVAILABLE_OBSERVED'
    except OSError:raise ValueError('etcdctl_executable_or_transport_setup_error')
    if p.returncode==0:
        try:
            if len(p.stdout)>1048576:raise ValueError('oversized')
            return json.loads(p.stdout),'RESPONDED'
        except (ValueError,UnicodeError):raise ValueError('invalid_etcdctl_json')
    err=p.stderr.decode('utf-8','replace').lower()[:4096]
    if any(x in err for x in DENIED_MARKERS):raise ValueError('authentication_or_tls_failure_not_quorum_evidence')
    if any(x in err for x in UNAVAILABLE_MARKERS):return None,'UNAVAILABLE_OBSERVED'
    raise ValueError('unknown_etcdctl_failure_cannot_infer_quorum')

def collect(args):
    if not args.ack_readonly_remote_observation:raise ValueError('explicit_remote_readonly_ack_required')
    topology=json.loads(Path(args.topology).read_text(encoding='utf-8'));e.validate_manifest(topology)
    if args.observer not in e.HOSTS or args.stage not in e.STAGES:raise ValueError('invalid_stage_observer')
    for f in (args.ca,args.cert,args.key,args.signing_key):
        if not Path(f).is_file():raise ValueError('missing_tls_material')
    output=Path(args.output)
    if output.exists():raise ValueError('refuse_overwrite_signed_observation')
    key=private_from_pem(Path(args.signing_key).read_bytes())
    certs=(args.ca,args.cert,args.key);items=[]
    for n in topology['members']:
        endpoint=f"https://{n['advertise_ip']}:{n['client_port']}"
        status,sflag=_run_readonly(args.etcdctl,endpoint,certs,['endpoint','status'])
        read,rflag=_run_readonly(args.etcdctl,endpoint,certs,['get',args.readonly_key,'--consistency=l'])
        if sflag==e.SUCCESS:
            cid,mid,leader,_=_status(status)
        else:cid=mid=leader=None
        if rflag==e.SUCCESS and sflag!=e.SUCCESS:raise ValueError('unexpected_read_without_status')
        detail='OK' if rflag==e.SUCCESS else ('NO_QUORUM_RESPONSE' if sflag==e.SUCCESS else 'NETWORK_OR_QUORUM_UNAVAILABLE')
        items.append(dict(host=n['id'],endpoint=endpoint,status=sflag,linearizable_read=rflag,
                          member_id=mid,cluster_id=cid,leader_id=leader,detail=detail))
    claim=e.claim(stage=args.stage,observer=args.observer,run_id=args.run_id,challenge=args.challenge,
        observations=items,topology=topology,source='etcdctl_remote_readonly')
    receipt=e.sign(claim,key)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf-8') as f:f.write(json.dumps(receipt,indent=2)+'\n')
    print('PHASE81_REMOTE_READONLY_OBSERVATION: RECORDED')
    print('NETWORK_CAUSE_AND_HOST_INDEPENDENCE: NOT_PROVEN')
    print('REPORT: '+str(output))
    print('PRODUCTION: BLOCKED')
    return 0

def assess(args):
    topo=json.loads(Path(args.topology).read_text(encoding='utf-8'))
    pins=json.loads(Path(args.pins).read_text(encoding='utf-8'))
    receipts=[json.loads(Path(f).read_text(encoding='utf-8')) for f in args.receipt]
    r=e.assess(topo,receipts,pins,require_live=True)
    print(json.dumps(r,indent=2));return 0

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    subs=parser.add_subparsers(dest='action',required=True)
    subs.add_parser('validate')
    rep=subs.add_parser('rehearse');rep.add_argument('--ack-disposable',action='store_true')
    c=subs.add_parser('collect-stage')
    for name in ('stage','observer','run-id','challenge','topology','ca','cert','key','signing-key','output'):
        c.add_argument('--'+name,required=True)
    c.add_argument('--readonly-key',default='/prooflayer/phase81/readonly-probe')
    c.add_argument('--etcdctl',default='etcdctl')
    c.add_argument('--ack-readonly-remote-observation',action='store_true')
    a=subs.add_parser('assess-live')
    a.add_argument('--topology',required=True);a.add_argument('--pins',required=True)
    a.add_argument('--receipt',required=True,action='append')
    args=parser.parse_args(argv)
    if args.action in ('collect-stage','assess-live'):
        try:return collect(args) if args.action=='collect-stage' else assess(args)
        except Exception as exc:
            # Avoid printing remote stderr, credentials, or untrusted JSON.
            print('PHASE81_'+args.action.upper().replace('-','_')+': BLOCKED '+type(exc).__name__+':'+str(exc),file=sys.stderr)
            print('PRODUCTION: BLOCKED',file=sys.stderr)
            return 1
    report=base()
    try:
        topo=json.loads(TOPOLOGY.read_text(encoding='utf-8'))
        report['topology']=e.validate_manifest(topo)
        if not (ROOT/'milestones/phase80/evidence.py').is_file():raise ValueError('phase80_baseline_missing')
        report['offline_policy']='PASS'
        if args.action=='validate':report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        else:
            if not args.ack_disposable:raise ValueError('ack_disposable_required')
            report['fixture_rehearsal']=rehearsal()
            report['status']='PASS'
            print('PASS PHASE81_TOPOLOGY_PREFLIGHT')
            print('PASS PHASE81_SYNTHETIC_FOUR_STAGE_SIGNED_RECONCILIATION')
            print('PASS PHASE81_NEGATIVE_EVIDENCE_GATES')
    except Exception as exc:
        report['errors'].append(type(exc).__name__+':'+str(exc))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    write_report(report)
    print('PHASE81_QUORUM_TRIAL: '+report['status'])
    print('PHASE81_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(REPORT))
    return 0 if report['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1

if __name__=='__main__':sys.exit(main())
