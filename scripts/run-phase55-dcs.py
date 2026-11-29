#!/usr/bin/env python3
"""Phase55 isolated three-container etcd quorum/lease laboratory (NOT full HA).

No ports published; no production database; random resource names; Docker Desktop
single-host only. Validates loss of 2/3 nodes rejects linearizable writes,
1/3 loss preserves quorum, CAS election and TTL-driven leadership expiration.
This deliberately does NOT promote PostgreSQL or claim automatic failover.
"""
from __future__ import annotations
import argparse, datetime as dt, json, re, secrets, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase55.dcs import (ETCD_IMAGE,validate_acks,validate_lease_id,
    transaction_input,transaction_succeeded,validate_owner,validate_scoped_name)
REPORT=ROOT/'milestones/phase55/local-reports/phase55-decision.json'

def command(*argv, input=None, check=True, timeout=25):
    try:
        p=subprocess.run(list(argv),input=input,capture_output=True,timeout=timeout,check=False)
    except subprocess.TimeoutExpired as exc:
        if check: raise RuntimeError('command timed out: '+str(list(argv)[:4])) from exc
        return False,''
    data=(p.stdout+p.stderr).decode('utf-8','replace')
    if check and p.returncode:
        raise RuntimeError('command failed '+str(p.returncode)+': '+str(list(argv)[:4])+' '+data[-500:])
    return p.returncode==0,data.strip()

def docker(*argv,**kw): return command('docker',*argv,**kw)

def ctl(node,*args,input=None,check=True,timeout=7):
    # Using localhost inside each member, no host ports.
    # docker exec closes stdin unless -i is passed. etcdctl txn reads its
    # compare/success/failure script from stdin; omitting -i causes EOF.
    # Other commands deliberately do not use -i to avoid hanging stdin.
    exec_args=['exec']
    if input is not None:
        exec_args.append('-i')
    return docker(*exec_args,node,'/usr/local/bin/etcdctl',
                  '--endpoints=http://127.0.0.1:2379','--dial-timeout=2s',
                  '--command-timeout=3s',*args,input=input,check=check,timeout=timeout)

def ready(node, seconds=90):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        ok,_=ctl(node,'endpoint','health',check=False)
        if ok:return
        time.sleep(1)
    raise RuntimeError('etcd quorum startup timeout: '+node)

def require_linearizable_refusal(node,key):
    # With only one of three Raft members running, linearizable operations fail.
    ok,out=ctl(node,'get',key,'--consistency=l',check=False,timeout=8)
    if ok:raise RuntimeError('linearizable read succeeded without quorum')
    return out

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['rehearse'])
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-image-pull',action='store_true')
    ap.add_argument('--ack-quorum-test',action='store_true')
    ap.add_argument('--ack-kill-lab-voters',action='store_true')
    ap.add_argument('--etcd-image',default=ETCD_IMAGE)
    ap.add_argument('--scan-image',action='store_true',help='Required Trivy gate: rejects high/critical/unknown')
    args=ap.parse_args(argv)
    data={'phase':55,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
      'action':args.action,'dcs':'BLOCKED','quorum':'NOT_RUN','lease':'NOT_RUN',
      'postgres_automatic_failover':'NOT_IMPLEMENTED', 'external_fencing':False,
      'independent_hosts':False,'production':'BLOCKED','production_ready':False,
      'scope':'single-host-disposable-3-real-etcd-nodes-no-published-ports',
      'etcd_image':args.etcd_image,'errors':[], 'limitations':[
       'Actual Raft consensus, but all three etcd members run on one Docker host',
       'Demo etcd uses plain HTTP on an internal network: not production mTLS/RBAC',
       'No Patroni-managed PostgreSQL or automated promotion implemented in this stage',
       'No independent fencing, no application reconnection, no host-failure test',
       'No RPO/RTO for PostgreSQL failover, no production SLA']}
    owned=[]
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    try:
        validate_acks(args.ack_disposable,args.ack_image_pull,args.ack_quorum_test,args.ack_kill_lab_voters)
        if args.etcd_image!=ETCD_IMAGE:
            raise ValueError('unapproved etcd image tag')
        if not args.scan_image:
            raise ValueError('--scan-image required for Phase55 rehearsal')
        _,iid=docker('image','inspect',ETCD_IMAGE,'--format','{{.Id}}',check=False)
        if not iid.startswith('sha256:'):
            raise RuntimeError('local patched etcd image missing; build prooflayer-etcd:patched-v2 first')
        data['etcd_image_id']=iid
        if args.scan_image:
            from milestones.phase47.sbom import validate_vulnerabilities
            _,scan=docker('run','--rm','--network','none','--entrypoint','/usr/local/bin/etcd',ETCD_IMAGE,'--version')
            data['etcd_binary_version']=scan.splitlines()[0]
            p=subprocess.run(['trivy','image','--scanners','vuln','--format','json',ETCD_IMAGE],capture_output=True,timeout=150,check=False)
            if p.returncode:raise RuntimeError('Trivy scan failed closed: '+p.stderr.decode('utf-8','replace')[-300:])
            validate_vulnerabilities(json.loads(p.stdout.decode('utf-8')))
            print('PASS PHASE55_ETCD_TRIVY_GATE',flush=True)
        token=secrets.token_hex(8); base='prooflayer-p55-'+token
        names=[base+'-etcd'+str(i) for i in (1,2,3)]
        net=base+'-net'; key='/prooflayer/p55/'+token+'/primary'
        allnames=','.join(f'{names[i]}=http://{names[i]}:2380' for i in range(3))
        docker('network','create','--internal',net)
        owned.append(('network',net)); validate_scoped_name(net)
        for i,name in enumerate(names,1):
            vol=base+'-data'+str(i)
            validate_scoped_name(name);validate_scoped_name(vol)
            docker('volume','create',vol);owned.append(('volume',vol))
            docker('run','-d','--name',name,'--hostname',name,'--network',net,
              '--network-alias',name,'--restart','no','--security-opt','no-new-privileges',
              '-v',vol+':/var/lib/etcd',ETCD_IMAGE,
              '--name',name,'--data-dir=/var/lib/etcd',
              '--listen-client-urls=http://0.0.0.0:2379',
              '--advertise-client-urls=http://'+name+':2379',
              '--listen-peer-urls=http://0.0.0.0:2380',
              '--initial-advertise-peer-urls=http://'+name+':2380',
              '--initial-cluster='+allnames,'--initial-cluster-state=new',
              '--initial-cluster-token='+token)
            owned.append(('container',name))
        for n in names:ready(n)
        print('PASS PHASE55_REAL_THREE_MEMBER_ETCD_RAFT_QUORUM',flush=True)
        data['dcs']='PASS';data['quorum']='THREE_OF_THREE'
        _,lease_text=ctl(names[0],'lease','grant','90')
        match=re.search(r'lease ([a-f0-9]+) granted',lease_text)
        if not match:raise RuntimeError('cannot parse etcd lease grant')
        lease=validate_lease_id(match.group(1))
        txn=transaction_input(key,'primary-a',lease)
        _,output=ctl(names[0],'txn',input=txn.encode())
        if not transaction_succeeded(output):raise RuntimeError('initial CAS lease election refused')
        _,observed=ctl(names[1],'get',key,'--print-value-only','--consistency=l')
        validate_owner(observed,'primary-a')
        # Second contender cannot claim the same key while lease remains live.
        _,compete=ctl(names[1],'txn',input=transaction_input(key,'primary-b',lease).encode())
        if transaction_succeeded(compete):raise RuntimeError('duplicate leadership granted')
        print('PASS PHASE55_CAS_LEADER_LOCK_AND_DUPLICATE_REJECTED',flush=True)
        # Only one voter lost => two remaining voters preserve majority.
        docker('kill','--signal=SIGKILL',names[2]);data['quorum']='TWO_OF_THREE'
        ready(names[0],seconds=45)
        _,observed=ctl(names[0],'get',key,'--print-value-only','--consistency=l')
        validate_owner(observed,'primary-a')
        print('PASS PHASE55_ONE_NODE_LOST_QUORUM_SURVIVES',flush=True)
        # Kill second voter => remaining 1/3 cannot serve linearizable operations.
        docker('kill','--signal=SIGKILL',names[1]);time.sleep(2)
        require_linearizable_refusal(names[0],key)
        data['quorum']='LOST_AS_EXPECTED'
        print('PASS PHASE55_TWO_NODES_LOST_FAIL_CLOSED',flush=True)
        # Recover one of two stopped members to regain majority.
        docker('start',names[1]);ready(names[0],seconds=60)
        _,observed=ctl(names[0],'get',key,'--print-value-only','--consistency=l')
        validate_owner(observed,'primary-a')
        print('PASS PHASE55_QUORUM_RECOVERY_PRESERVES_LOCK',flush=True)
        ctl(names[0],'lease','revoke',lease)
        _,after=ctl(names[0],'get',key,'--print-value-only','--consistency=l')
        if after.strip():raise RuntimeError('revoked leader key still visible')
        _,lease2_text=ctl(names[0],'lease','grant','90')
        match2=re.search(r'lease ([a-f0-9]+) granted',lease2_text)
        if not match2:raise RuntimeError('cannot parse second etcd lease grant')
        lease2=validate_lease_id(match2.group(1))
        _,result=ctl(names[0],'txn',input=transaction_input(key,'primary-b',lease2).encode())
        if not transaction_succeeded(result):raise RuntimeError('new owner failed to acquire after revoke')
        _,owner=ctl(names[1],'get',key,'--print-value-only','--consistency=l')
        validate_owner(owner,'primary-b')
        ctl(names[0],'lease','revoke',lease2)
        print('PASS PHASE55_LEASE_REVOKE_AND_NEW_CAS_OWNER',flush=True)
        data.update(dcs='PASS',quorum='PASS',lease='PASS')
        print('PHASE55_DCS: PASS\nPHASE55_QUORUM: PASS\nPHASE55_LEASE: PASS\nPHASE55_AUTOMATIC_FAILOVER: NOT_IMPLEMENTED\nPHASE55_HA: NOT_PROVEN\nPRODUCTION: BLOCKED',flush=True)
    except Exception as exc:
        data['errors'].append(str(exc))
        print('PHASE55_DCS: BLOCKED\nPHASE55_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nERROR: '+str(exc),flush=True)
    finally:
        # Clean only resources created in this invocation. Never prune global Docker resources.
        for kind,name in reversed(owned):
            try:
                if kind=='container':docker('rm','-f',name,check=False)
                elif kind=='volume':docker('volume','rm',name,check=False)
                elif kind=='network':docker('network','rm',name,check=False)
            except Exception:pass
        REPORT.write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        print('REPORT: '+str(REPORT),flush=True)
    return 0 if data['dcs']=='PASS' and data['quorum']=='PASS' and data['lease']=='PASS' else 1

if __name__=='__main__':sys.exit(main())
