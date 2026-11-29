#!/usr/bin/env python3
"""Phase56 opt-in isolated etcd3 + Patroni/PostgreSQL automatic failover laboratory.

Starts only a uniquely named Compose project. Never points to real PGDATA. Explicit
operator acknowledgements and fail-closed Trivy scans required. NO production HA.
"""
from __future__ import annotations
import argparse, datetime as dt, json, os, re, secrets, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase56.lab import ETCD_IMAGE,ETCD_EXPECTED_IMAGE_ID,PG_IMAGE,validate_acks,project_name,validate_roles,ensure_tenant_rows
from milestones.phase47.sbom import validate_vulnerabilities
REPORT=ROOT/'milestones/phase56/local-reports/phase56-decision.json'
COMPOSE=ROOT/'milestones/phase56/compose.yml'


def run(cmd,*,env=None,timeout=90,check=True):
    try:
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=timeout,env=env)
    except subprocess.TimeoutExpired as ex:
        raise RuntimeError('command timeout: '+str(cmd[:6])) from ex
    # stdout is the machine-readable channel; stderr may contain Trivy/Compose
    # warnings and must never be appended to JSON or SQL results.
    stdout=p.stdout.strip()
    if check and p.returncode:
        diagnostics=(p.stderr.strip() or stdout)[-1000:]
        raise RuntimeError('command failed '+str(p.returncode)+': '+str(cmd[:6])+' '+diagnostics)
    return p.returncode==0,stdout


def scan(image):
    _,text=run(['trivy','image','--scanners','vuln','--format','json',image],timeout=210)
    validate_vulnerabilities(json.loads(text))
    return run(['docker','image','inspect',image,'--format','{{.Id}}'])[1]


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['rehearse'])
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-security-scan',action='store_true')
    ap.add_argument('--ack-kill-lab-primary',action='store_true')
    ap.add_argument('--ack-delete-lab-volumes',action='store_true')
    ap.add_argument('--scan-images',action='store_true')
    args=ap.parse_args(argv)
    result={'phase':56,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'patroni':'NOT_RUN','replication':'NOT_RUN','automatic_failover':'NOT_RUN',
       'forced_rls':'NOT_RUN','etcd_quorum':'NOT_RUN','rejoin':'NOT_TESTED',
       'independent_hosts':False,'external_fencing':False,'client_reconnection':'NOT_TESTED',
       'rpo_seconds':None,'rto_seconds':None,'ha':'NOT_PROVEN',
       'production':'BLOCKED','production_ready':False,'errors':[],
       'scope':'disposable-single-docker-host-3-etcd-2-patroni-postgres-no-published-ports',
       'limitations':['Only one Docker host; not multi-host/high availability proof',
         'etcd traffic uses HTTP and Patroni REST is private lab HTTP, no mTLS/RBAC',
         'Primary is SIGKILL-fenced in experiment, not independent STONITH',
         'PostgreSQL asynchronous replication; no zero-data-loss guarantee',
         'No client proxy/connection switchover, failback/rejoin, or external host partition test']}
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    started=False; env=None; project=None
    try:
        validate_acks(args.ack_disposable,args.ack_security_scan,args.ack_kill_lab_primary,args.ack_delete_lab_volumes)
        if not args.scan_images:raise ValueError('--scan-images is mandatory')
        for im in (ETCD_IMAGE,PG_IMAGE):
            image_id=scan(im)
            if im==ETCD_IMAGE and image_id!=ETCD_EXPECTED_IMAGE_ID:
                raise RuntimeError('etcd image identity differs from Phase55 operator-verified image')
            result[('etcd' if im==ETCD_IMAGE else 'patroni')+'_image_id']=image_id
        print('PASS PHASE56_MANDATORY_TRIVY_GATES',flush=True)
        token=secrets.token_hex(8)
        project=project_name(token)
        env=os.environ.copy()
        env.update(P56_TOKEN=token,P56_SCOPE='lab'+token,
                   P56_PG_PASSWORD=secrets.token_urlsafe(25),
                   P56_REPL_PASSWORD=secrets.token_urlsafe(25))
        command=['docker','compose','-p',project,'-f',str(COMPOSE)]
        def compose(*args,timeout=90,check=True):
            return run(command+list(args),env=env,timeout=timeout,check=check)
        def pg(service,query,db='postgres'):
            if service not in ('pg1','pg2'):raise ValueError('invalid lab service')
            return compose('exec','-T','-u','postgres',service,'psql','-X','-v','ON_ERROR_STOP=1',
                  '-h','/tmp','-U','postgres','-d',db,'-At','-c',query,timeout=25)[1]
        def patroni(service):
            script=('import json,urllib.request; '
               'r=urllib.request.urlopen("http://127.0.0.1:8008/patroni",timeout=3); '
               'd=json.load(r); print(json.dumps({"role":d.get("role"),"state":d.get("state")}))')
            ok,out=compose('exec','-T',service,'/opt/patroni-venv/bin/python','-c',script,
                   timeout=12,check=False)
            if not ok:return None
            try:return json.loads(out)
            except (ValueError,TypeError):return None
        def await_roles(seconds=180):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                found={n:patroni(n) for n in ('pg1','pg2')}
                if all(v and v.get('state')=='running' for v in found.values()):
                    states={n:found[n]['role'] for n in found}
                    try:return validate_roles(states)
                    except (RuntimeError,ValueError):pass
                time.sleep(3)
            details={n:patroni(n) for n in ('pg1','pg2')}
            raise RuntimeError('Patroni roles not ready: '+str(details))
        def wait_query(service,query,expected,seconds=90):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                try:
                    if pg(service,query)==expected:return
                except RuntimeError:pass
                time.sleep(2)
            raise RuntimeError('SQL observation timeout: '+query[:100])
        def check_rls(service):
            if pg(service,"SELECT relrowsecurity::text||','||relforcerowsecurity::text FROM pg_class WHERE relname='tenant_records'")!='true,true':
                raise RuntimeError('FORCED RLS disabled')
            for tenant in ('A','B'):
                q=("SET ROLE phase56_reader; SELECT set_config('app.tenant_id','"+tenant+"',false); "
                   "SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records")
                ensure_tenant_rows(pg(service,q).splitlines()[-1],tenant)
        compose('config','--quiet')
        started=True
        compose('up','-d','etcd1','etcd2','etcd3',timeout=100)
        # Verify actual etcd quorum from inside etcd node.
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            ok,out=compose('exec','-T','etcd1','/usr/local/bin/etcdctl','--endpoints=http://127.0.0.1:2379',
                     'endpoint','health',check=False,timeout=12)
            if ok:break
            time.sleep(2)
        else:raise RuntimeError('etcd majority not ready')
        result['etcd_quorum']='PASS'
        print('PASS PHASE56_REAL_ETCD3_QUORUM',flush=True)
        compose('up','-d','pg1','pg2',timeout=100)
        primary,standby=await_roles(seconds=220)
        result['patroni']='PASS'
        print('PASS PHASE56_PATRONI_PRIMARY_AND_REPLICA',flush=True)
        wait_query(primary,"SELECT count(*) FROM pg_stat_replication WHERE state='streaming'",'1')
        wait_query(standby,'SELECT pg_is_in_recovery()','t')
        result['replication']='PASS'
        print('PASS PHASE56_STREAMING_REPLICATION',flush=True)
        seed=("CREATE ROLE phase56_reader NOLOGIN NOBYPASSRLS; "
              "CREATE TABLE tenant_records(tenant_id text NOT NULL, contract_id text PRIMARY KEY); "
              "INSERT INTO tenant_records VALUES ('A','contract-a'),('B','contract-b'); "
              "ALTER TABLE tenant_records ENABLE ROW LEVEL SECURITY; "
              "ALTER TABLE tenant_records FORCE ROW LEVEL SECURITY; "
              "CREATE POLICY tenant_guard ON tenant_records USING (tenant_id=current_setting('app.tenant_id',true)); "
              "GRANT USAGE ON SCHEMA public TO phase56_reader; "
              "GRANT SELECT ON tenant_records TO phase56_reader; "
              "CREATE TABLE failover_markers(marker text PRIMARY KEY)")
        pg(primary,seed)
        marker=secrets.token_hex(12)
        pg(primary,"INSERT INTO failover_markers VALUES ('"+marker+"')")
        wait_query(standby,'SELECT marker FROM failover_markers',marker)
        check_rls(standby)
        print('PASS PHASE56_PREVERIFIED_MARKER_AND_FORCED_RLS',flush=True)
        result['forced_rls']='PRE_PROMOTION_PASS'
        start=time.monotonic()
        compose('kill','-s','SIGKILL',primary,timeout=25)
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            pstate=patroni(standby)
            if pstate and pstate.get('state')=='running' and pstate.get('role') in ('leader','primary','master'):
                try:
                    if pg(standby,'SELECT pg_is_in_recovery()')=='f':break
                except RuntimeError:pass
            time.sleep(2)
        else:raise RuntimeError('standby was not automatically promoted under Patroni')
        result['rto_seconds']=round(time.monotonic()-start,3)
        result['rto_scope']='Docker kill to verified PostgreSQL writable, excludes client routing'
        if pg(standby,'SELECT marker FROM failover_markers')!=marker:
            raise RuntimeError('preverified replicated marker absent after failover')
        check_rls(standby)
        pg(standby,"INSERT INTO failover_markers VALUES ('new-primary-write')")
        # The old primary container must remain stopped; no split-brain under this kill scenario.
        ok,oldrunning=compose('ps','--status','running','--services',check=False)
        if not ok or primary in oldrunning.splitlines():
            raise RuntimeError('old primary unexpectedly running after fencing')
        result['automatic_failover']='PASS';result['forced_rls']='PASS'
        print('PASS PHASE56_AUTOMATIC_FAILOVER_AND_WRITABLE_STANDBY',flush=True)
        print('PASS PHASE56_POST_PROMOTION_FORCED_RLS_AND_MARKER',flush=True)
        print('PASS PHASE56_OLD_PRIMARY_STOPPED',flush=True)
        print('PHASE56_PATRONI: PASS\nPHASE56_FAILOVER: PASS\nPHASE56_HA: NOT_PROVEN\nPRODUCTION: BLOCKED',flush=True)
    except Exception as exc:
        result['errors'].append(str(exc))
        print('PHASE56_PATRONI: BLOCKED\nPHASE56_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nERROR: '+str(exc),flush=True)
    finally:
        if started and project and env:
            # Cleanup only project-local disposable containers, networks and volumes.
            try:run(['docker','compose','-p',project,'-f',str(COMPOSE),'down','-v','--remove-orphans'],
                env=env,timeout=90)
            except Exception as ex:result['errors'].append('cleanup: '+str(ex))
        REPORT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print('REPORT: '+str(REPORT),flush=True)
    return 0 if result['automatic_failover']=='PASS' and not result['errors'] else 1

if __name__=='__main__':sys.exit(main())
