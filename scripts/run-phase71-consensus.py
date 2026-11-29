#!/usr/bin/env python3
"""Phase71 isolated 3-etcd quorum-loss rehearsal. DESTRUCTIVE TO THIS LAB ONLY.

No host ports, no fencing, no PostgreSQL promotion. Docker Desktop required.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT=Path(__file__).resolve().parents[1]
COMPOSE=ROOT/'milestones/phase71'/'compose.yml'
REPORT=ROOT/'milestones/phase71'/'local-reports'/'phase71-decision.json'


def run(cmd,env=None,timeout=240):
    p=subprocess.run(cmd,text=True,encoding="utf-8",errors="replace",capture_output=True,timeout=timeout,env=env)
    if p.returncode!=0:
        raise RuntimeError('command_failed:'+str(cmd[:5])+': '+(p.stderr or p.stdout)[-3500:])
    return p.stdout


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('rehearse',))
    for flag in ('ack-disposable','ack-security-scan','ack-stop-lab-etcd-majority','ack-delete-lab-volumes'):
        parser.add_argument('--'+flag,action='store_true',required=True)
    parser.add_argument('--scan-images',action='store_true',required=True)
    args=parser.parse_args(argv)
    run_id=uuid.uuid4().hex[:16]
    project='prooflayer-p71-'+run_id
    env=os.environ.copy();env['P71_TOKEN']='prooflayer-p71-'+run_id;env['P71_RUN_ID']=run_id
    base=['docker','compose','-p',project,'-f',str(COMPOSE)]
    result={'phase':71,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'scope':'disposable-single-docker-host-3-etcd-consensus-replay-lab-only',
       'status':'BLOCKED','real_distributed_etcd_executed':False,'completed_stages':[],
       'majority_loss_fail_closed':'NOT_RUN','replay_after_recovery':'NOT_RUN',
       'independent_hosts':False,'etcd_tls_auth':False,'real_fencing_executed':False,
       'real_promotion_authorized':False,'ha':'NOT_PROVEN','production':'BLOCKED',
       'production_ready':False,'errors':[], 'limitations':[
       'One Docker host, not independent multi-host consensus HA',
       'Disposable etcd uses unauthenticated HTTP on an internal Docker network',
       'No real fencing, no Patroni promotion, no production approval',
       'No independent key authority and no RPO guarantee']}
    started=False
    try:
        run(['docker','info','--format','{{.ServerVersion}}'],timeout=30)
        for image in ('prooflayer-etcd:patched-v2','prooflayer-phase58-client:lab-v1'):
            run(['docker','image','inspect',image,'--format','{{.Id}}'],timeout=30)
            run(['trivy','image','--scanners','vuln','--severity','HIGH,CRITICAL,UNKNOWN',
                 '--exit-code','1',image],timeout=180)
        result['security_scan']='PASS'
        # The earlier Patroni base lacks cryptography. Use the existing, previously
        # built Phase58 client image, which embeds the verified offline wheel.
        # Verify the exact interpreter used by our probe before starting etcd.
        dependency_smoke=run(['docker','run','--rm','--network','none',
            '--entrypoint','/opt/patroni-venv/bin/python',
            'prooflayer-phase58-client:lab-v1','-c',
            'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; '
            'assert len(Ed25519PrivateKey.generate().sign(b"phase71")) == 64; '
            'print("PHASE71_CRYPTO_SMOKE: PASS")'],timeout=60)
        if 'PHASE71_CRYPTO_SMOKE: PASS' not in dependency_smoke:
            raise RuntimeError('probe_cryptography_smoke_missing')
        result['probe_dependency_smoke']='PASS'
        started=True
        run(base+['up','-d','etcd1','etcd2','etcd3'],env=env,timeout=180)
        def probe(action):
            env2=env.copy();env2['P71_ACTION']=action
            out=run(base+['run','--rm','-T','-e','PHASE71_ACTION='+action,'probe'],env=env2,timeout=180)
            lines=[x.split('=',1)[1] for x in out.splitlines() if x.startswith('PHASE71_PROBE_RESULT=')]
            if not lines:raise RuntimeError('missing_probe_result:'+out[-1500:])
            data=json.loads(lines[-1]);assert data['status']=='PASS' and data['action']==action
            result['completed_stages'].append(action)
            result[action]=data
            print('PASS PHASE71_'+action.upper()+'_CONSENSUS_LAB')
        probe('before')
        # Stop exactly two etcd peers, leaving only one member (no majority).
        run(base+['stop','-t','5','etcd2','etcd3'],env=env,timeout=90)
        probe('during')
        result['majority_loss_fail_closed']='PASS'
        run(base+['start','etcd2','etcd3'],env=env,timeout=90)
        probe('after')
        result['replay_after_recovery']='PASS'
        result['status']='PASS';result['real_distributed_etcd_executed']=True
    except Exception as exc:
        result['errors'].append(type(exc).__name__+': '+str(exc))
        print('PHASE71_CONSENSUS_LAB: BLOCKED')
        print('ERROR: '+result['errors'][-1])
    finally:
        if started:
            try:run(base+['down','--volumes','--remove-orphans'],env=env,timeout=120)
            except Exception as exc:
                result['errors'].append('cleanup_failed:'+type(exc).__name__+': '+str(exc))
                result['status']='BLOCKED'
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        print('PHASE71_CONSENSUS_LAB: '+result['status'])
        print('PHASE71_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(REPORT))
    return 0 if result['status']=='PASS' and not result['errors'] else 1

if __name__=='__main__':sys.exit(main())
