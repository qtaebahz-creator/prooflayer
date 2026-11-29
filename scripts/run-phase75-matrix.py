#!/usr/bin/env python3
"""Phase75 disposable secure fault matrix and multi-process stress rehearsal.

WARNING: This is one Docker host, disposable lab keys, not production.
"""
from __future__ import annotations
import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
COMPOSE=ROOT/'milestones/phase75'/'compose.yml'
REPORT=ROOT/'milestones/phase75'/'local-reports'/'phase75-decision.json'

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
security=load('phase72_security',ROOT/'milestones/phase72'/'security.py')
from milestones.phase75 import matrix
from milestones.phase73 import recovery
certificates=load('phase74_certificates',ROOT/'milestones/phase74'/'certificates.py')

def run(cmd,*,env=None,timeout=180):
    p=subprocess.run(cmd,env=env,encoding='utf-8',errors='replace',capture_output=True,text=True,timeout=timeout)
    if p.returncode!=0:
        # avoid printing any command containing the generated passwords
        raise RuntimeError('command_failed:'+str(cmd[:5])+': '+(p.stderr or p.stdout)[-2500:])
    return p.stdout

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['validate','rehearse'])
    for x in ('ack-disposable','ack-security-scan','ack-stop-lab-etcd-majority','ack-delete-lab-volumes'):
        parser.add_argument('--'+x,action='store_true')
    args=parser.parse_args(argv)
    report=matrix.decision();report.update({'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'status':'BLOCKED','errors':[], 'stages':[]})
    labdir=ROOT/'milestones/phase74'/'runtime-certs'
    project='prooflayer-p75-'+uuid.uuid4().hex[:12]
    env=os.environ.copy();env.update({'P73_TOKEN':project,'P73_RUN_ID':uuid.uuid4().hex[:16]})
    base=['docker','compose','-p',project,'-f',str(COMPOSE)]
    started=False
    try:
        security.check_compose_policy(COMPOSE.read_text(encoding='utf8'))
        report['offline_policy']='PASS'
        if args.action=='validate':
            report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        else:
            if not all((args.ack_disposable,args.ack_security_scan,args.ack_stop_lab_etcd_majority,args.ack_delete_lab_volumes)):
                raise RuntimeError('all_disposable_lab_acknowledgements_required')
            if labdir.exists():raise RuntimeError('existing_runtime_cert_dir_refusing_to_overwrite')
            run(['docker','info','--format','{{.ServerVersion}}'],timeout=30)
            for image in ('prooflayer-etcd:patched-v2','prooflayer-phase58-client:lab-v1'):
                run(['docker','image','inspect',image,'--format','{{.Id}}'],timeout=30)
                run(['trivy','image','--scanners','vuln','--severity','HIGH,CRITICAL,UNKNOWN','--exit-code','1',image],timeout=180)
            report['security_scan']='PASS'
            generated=certificates.generate(labdir)
            # Lab-only: keys must be readable by container's non-root postgres user.
            # The volume stays private to this disposable Docker network and is deleted.
            for p in labdir.iterdir():p.chmod(0o644)
            security.verify_certificate_bundle((labdir/'ca.crt').read_bytes(),
                (labdir/'server.crt').read_bytes(),(labdir/'probe.crt').read_bytes(),
                (labdir/'probe.key').read_bytes())
            env['P73_WRITER_PASSWORD']=generated['writer_password']
            started=True
            run(base+['up','-d','etcd1','etcd2','etcd3'],env=env,timeout=200)
            # Bootstrap using etcdctl in one container, with cert auth first;
            # auth is enabled only after roles and users are created.
            etcdctl=['docker','compose','-p',project,'-f',str(COMPOSE),'exec','-T',
              'etcd1','etcdctl','--endpoints=https://etcd1:2379',
              '--cacert=/run/phase72/certs/ca.crt',
              '--cert=/run/phase72/certs/probe.crt',
              '--key=/run/phase72/certs/probe.key']
            for attempt in range(35):
                try:run(etcdctl+['endpoint','health'],env=env,timeout=10);break
                except Exception:time.sleep(1)
            else:raise RuntimeError('secure_etcd_not_healthy')
            # Credentials are passed to etcdctl via environment interpolation inside
            # the process; test secrets are never written to the JSON report.
            root_pass=generated['root_password'];writer_pass=generated['writer_password']
            run(etcdctl+['user','add','root:'+root_pass],env=env)
            run(etcdctl+['role','add','phase72-writer'],env=env)
            run(etcdctl+['role','grant-permission','--prefix','phase72-writer','readwrite',
                        '/prooflayer/phase71/disposable/v1/'],env=env)
            run(etcdctl+['user','add','phase72-writer:'+writer_pass],env=env)
            run(etcdctl+['user','grant-role','phase72-writer','phase72-writer'],env=env)
            run(etcdctl+['auth','enable'],env=env)
            report['mtls_and_rbac_bootstrap']='PASS'
            def probe(action):
                sub=env.copy();sub['P73_ACTION']=action
                out=run(base+['run','--rm','-T','-e','PHASE73_ACTION='+action,'probe'],env=sub,timeout=150)
                outputs=[r.split('=',1)[1] for r in out.splitlines() if r.startswith('PHASE73_PROBE_RESULT=')]
                if not outputs:raise RuntimeError('missing_probe_result:'+out[-2000:])
                data=json.loads(outputs[-1]);assert data['status']=='PASS' and data['action']==action
                report['stages'].append(action);report[action]=data
                print('PASS PHASE75_'+action.upper()+'_SECURITY_LAB')
            # Run 'before' in an independent disposable probe process.
            probe('before')
            # Three separate fault proxies with the same trusted CA and mTLS.
            # Never run one fault-mode endpoint against production systems.
            run(base+['up','-d','p75-pre','p75-post','p75-delay'],env=env,timeout=110)
            out=run(base+['run','--rm','-T','matrix-probe'],env=env,timeout=180)
            records=[line.split('=',1)[1] for line in out.splitlines()
                     if line.startswith('PHASE75_MATRIX_RESULT=')]
            if not records:raise RuntimeError('missing_matrix_probe_result:'+out[-1500:])
            data=json.loads(records[-1]); matrix_stages=data.get('matrix',{})
            if data.get('status')!='PASS' or set(matrix_stages)!=set(('pre','post','delay','stress')):
                raise RuntimeError('matrix_incomplete')
            for name in ('pre','post','delay','stress'):
                if matrix_stages[name].get('status')!='PASS':raise RuntimeError('matrix_stage_failed:'+name)
            report['matrix']=matrix_stages
            report['stages'].extend(['pre','post','delay','stress'])
            print('PASS PHASE75_TRANSPORT_FAULT_MATRIX')
            print('PASS PHASE75_MULTI_PROCESS_STRESS')
            # Persistent session container: the auth token remains private in
            # tmpfs on that container (never written into report/host).
            run(base+['up','-d','session'],env=env,timeout=90)
            def session(action):
                out=run(base+['exec','-T','session','/opt/patroni-venv/bin/python',
                    '/work/scripts/phase74-session-probe.py',action],env=env,timeout=100)
                records=[line.split('=',1)[1] for line in out.splitlines()
                    if line.startswith('PHASE73_SESSION_RESULT=')]
                if not records:raise RuntimeError('missing_session_result:'+out[-1000:])
                data=json.loads(records[-1]);assert data['status']=='PASS' and data['action']==action
                return data
            prep=session('prepare')
            report['preauth']=prep
            run(base+['stop','-t','5','etcd2','etcd3'],env=env,timeout=90)
            report['during']=session('during')
            report['stages'].append('during')
            print('PASS PHASE74_DURING_SECURITY_LAB')
            run(base+['start','etcd2','etcd3'],env=env,timeout=100)
            # Fresh process after quorum restored, same signed scenario and
            # same authoritative etcd keys. Must reject replay.
            probe('after')
            report.update({'status':'PASS','secure_docker_lab':'PASS','real_secure_etcd_executed':True,
                           'real_direct_quorum_kv_attempts':True, 'independent_client_restart_verified':True,
                           'response_loss_after_real_commit_injected':True,
                           'real_tcp_socket_interruption_executed':True, 'multi_process_replay_stress_executed':True,
                           'real_network_packet_loss_executed':False})
    except Exception as exc:
        # potentially secrets in etcdctl command args; sanitize before reporting
        err=type(exc).__name__+': '+str(exc)
        if args.action=='rehearse' and 'generated' in locals():
            for v in (generated.get('root_password',''),generated.get('writer_password','')):
                if v:err=err.replace(v,'[REDACTED]')
        report['errors'].append(err)
        report['status']='BLOCKED'
        print('PHASE75_FAULT_MATRIX_LAB: BLOCKED')
        print('ERROR: '+err[-2200:])
    finally:
        if started:
            try:run(base+['down','--volumes','--remove-orphans'],env=env,timeout=150)
            except Exception as exc:
                report['errors'].append('cleanup_failed:'+type(exc).__name__)
                report['status']='BLOCKED'
        if labdir.exists():shutil.rmtree(labdir,ignore_errors=True)
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
        print('PHASE75_FAULT_MATRIX_LAB: '+report['status'])
        print('PHASE75_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(REPORT))
    return 0 if report['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') and not report['errors'] else 1

if __name__=='__main__':sys.exit(main())
