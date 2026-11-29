#!/usr/bin/env python3
"""Phase64 STRICT vs RELAXED synchronous-standby loss, isolated Docker laboratory.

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
from milestones.phase62.rpo_metrics import reconcile_acknowledged
REPORT_ROOT=ROOT/'milestones/phase64/local-reports'
COMPOSE=ROOT/'milestones/phase62/compose.yml'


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
    ap.add_argument('--mode',choices=('strict','relaxed'),required=True)
    ap.add_argument('--trial-id',required=True,help='safe unique identifier, a-z A-Z 0-9 hyphen underscore')
    args=ap.parse_args(argv)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}',args.trial_id):ap.error('invalid --trial-id')
    report=REPORT_ROOT/(args.trial_id+'.json')
    result={'phase':64,'trial_id':args.trial_id,'phase64_requested_mode':args.mode,'phase64_sync_config_verified':False,'phase64_configuration':'NOT_RUN','utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'patroni':'NOT_RUN','replication':'NOT_RUN','automatic_failover':'NOT_RUN',
       'forced_rls':'NOT_RUN','etcd_quorum':'NOT_RUN','rejoin':'NOT_RUN',
       'independent_hosts':False,'external_fencing':False,'client_reconnection':'NOT_RUN',
       'rpo_seconds':None,'rto_seconds':None,'client_rto_seconds':None,'ha':'NOT_PROVEN','application_before':'NOT_RUN','application_after':'NOT_RUN','application_rejoin':'NOT_RUN','application_http_e2e':'NOT_RUN','http_before':'NOT_RUN','http_during':'NOT_RUN','http_after':'NOT_RUN','http_rejoin':'NOT_RUN','phase60_before':'NOT_RUN','phase60_during':'NOT_RUN','phase60_after':'NOT_RUN','phase60_rejoin':'NOT_RUN','phase61_before':'NOT_RUN','phase61_during':'NOT_RUN','phase61_after':'NOT_RUN','phase61_rejoin':'NOT_RUN','phase62_durability':'NOT_RUN','phase62_lsn_sampling':'NOT_RUN','phase62_reconciliation':'NOT_RUN','phase62_rpo_proven':'NOT_PROVEN','phase62_mode':args.mode,
       'production':'BLOCKED','production_ready':False,'errors':[],
       'scope':'disposable-single-docker-host-3-etcd-2-patroni-postgres-1-proxy-no-published-ports',
       'limitations':['Only one Docker host; not multi-host/high availability proof',
         'etcd traffic uses HTTP and Patroni REST is private lab HTTP, no mTLS/RBAC',
         'Primary is SIGKILL-fenced in experiment, not independent STONITH',
         'PostgreSQL asynchronous replication; marker preverified on replica only; zero-data-loss not proven',
         'Existing live PostgreSQL TCP connections are not preserved; HTTP sessions are revalidated through new database connections', 'Single Docker host only, private self-signed ephemeral HTTPS certificate, no independent TLS trust deployment', 'No in-flight write survival or exactly-once semantics proven; Phase61 checks same-key at-most-one DB row for lab requests only', 'Phase63 single-host replication trials are observations, not general RPO guarantees', 'Synchronous comparison is verified only per trial; overall time-based RPO remains unproven']}
    report.parent.mkdir(parents=True,exist_ok=True)
    started=False; env=None; project=None; bootstrap_container=None; current_stage="initialization"
    try:
        validate_acks(args.ack_disposable,args.ack_security_scan,args.ack_kill_lab_primary,args.ack_delete_lab_volumes)
        if not args.scan_images:raise ValueError('--scan-images is mandatory')
        for im in (ETCD_IMAGE,PG_IMAGE,'prooflayer-phase57-proxy:patched-v3','prooflayer-phase58-client:lab-v1','prooflayer-phase61-http:lab-v1'):
            image_id=scan(im)
            if im==ETCD_IMAGE and image_id!=ETCD_EXPECTED_IMAGE_ID:
                raise RuntimeError('etcd image identity differs from Phase55 operator-verified image')
            result[('etcd' if im==ETCD_IMAGE else 'patroni' if im==PG_IMAGE else 'proxy' if im=='prooflayer-phase57-proxy:patched-v3' else 'appclient' if im=='prooflayer-phase58-client:lab-v1' else 'http')+'_image_id']=image_id
        print('PASS PHASE57_MANDATORY_TRIVY_GATES',flush=True)
        token=secrets.token_hex(8)
        project='prooflayer-p57-'+token
        env=os.environ.copy()
        env.update(P56_TOKEN=token,P56_SCOPE='lab'+token,
                   P56_PG_PASSWORD=secrets.token_urlsafe(25),
                   P56_REPL_PASSWORD=secrets.token_urlsafe(25),P58_APP_PASSWORD=secrets.token_urlsafe(25),P59_LOGIN_PASSWORD=secrets.token_urlsafe(24))
        command=['docker','compose','-p',project,'-f',str(COMPOSE)]
        def compose(*args,timeout=90,check=True):
            return run(command+list(args),env=env,timeout=timeout,check=check)
        def pg(service,query,db='postgres'):
            if service not in ('pg1','pg2'):raise ValueError('invalid lab service')
            return compose('exec','-T','-u','postgres',service,'psql','-X','-v','ON_ERROR_STOP=1',
                  '-h','/tmp','-U','postgres','-d',db,'-At','-c',query,timeout=25)[1]
        def via_proxy(query,seconds=15):
            # New TCP connection per query, routed via current /primary REST status.
            # Connect inside the isolated proxy container; no published ports.
            code=("import os,psycopg; "
                  "c=psycopg.connect(host='127.0.0.1',port=15432,dbname='postgres',"
                  "user='postgres',password=os.environ['PGPASSWORD'],connect_timeout=4); "
                  "cur=c.cursor(); cur.execute("+repr(query)+"); "
                  "v=cur.fetchone()[0];c.commit();print(str(v));c.close()")
            return compose('exec','-T','proxy','/opt/patroni-venv/bin/python','-c',code,
                          timeout=seconds)[1]
        def wait_proxy(query,expected,seconds=100):
            deadline=time.monotonic()+seconds
            last_error='no attempt completed'
            while time.monotonic()<deadline:
                try:
                    actual=via_proxy(query)
                    if actual==expected:return
                    last_error='unexpected SQL result: '+repr(actual[:160])
                except RuntimeError as exc:
                    last_error=str(exc)[-600:]
                time.sleep(2)
            roles={n:patroni(n) for n in ('pg1','pg2')}
            # Capture only scoped proxy logs, never entire environment or command
            # arguments. These logs show cached addresses and listener startup.
            _,proxy_logs=compose('logs','--no-color','--tail','30','proxy',
                                 timeout=12,check=False)
            # Diagnostics are capped and do not contain passwords or full environment.
            raise RuntimeError('proxy SQL check timed out: '+query[:90]+
                               '; patroni_roles='+str(roles)+
                               '; proxy_logs_tail='+proxy_logs[-1000:]+
                               '; last_error='+last_error)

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
        current_stage='compose_config'
        compose('config','--quiet')
        started=True
        current_stage='etcd_startup'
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
        print('PASS PHASE57_REAL_ETCD3_QUORUM',flush=True)
        current_stage='postgres_proxy_startup'
        compose('up','-d','pg1','pg2','proxy',timeout=100)
        primary,standby=await_roles(seconds=220)
        result['patroni']='PASS'
        print('PASS PHASE57_PATRONI_PRIMARY_AND_REPLICA',flush=True)
        wait_query(primary,"SELECT count(*) FROM pg_stat_replication WHERE state='streaming'",'1')
        wait_query(standby,'SELECT pg_is_in_recovery()','t')
        result['replication']='PASS'
        print('PASS PHASE57_STREAMING_REPLICATION',flush=True)
        wait_proxy('SELECT pg_is_in_recovery()', 'False')
        result['client_reconnection']='PRE_FAILOVER_PASS'
        print('PASS PHASE57_PROXY_ROUTES_PRIMARY',flush=True)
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
        wait_proxy('SELECT marker FROM failover_markers',marker)
        wait_query(standby,'SELECT marker FROM failover_markers',marker)
        check_rls(standby)
        print('PASS PHASE57_PREVERIFIED_MARKER_AND_FORCED_RLS',flush=True)
        current_stage='application_repository_init'
        compose('run','--rm','--no-deps','appclient','init',timeout=80)
        current_stage='application_repository_before'
        compose('run','--rm','--no-deps','appclient','before',timeout=80)
        result['application_before']='PASS'
        print('PASS PHASE58_ACTUAL_REPOSITORY_WORKLOAD_BEFORE_FAILOVER',flush=True)
        # Compose attached 'run' may return 137 without a reliable state record.
        # Start a unique detached lab container and inspect its terminal state.
        current_stage='http_bootstrap'
        bootstrap_container='prooflayer-p59-bootstrap-'+token
        try:
            compose('run','-d','--name',bootstrap_container,'--no-deps',
                    '--entrypoint','/opt/patroni-venv/bin/python',
                    'apphttp','/opt/phase59/bootstrap.py',timeout=90)
            ok,exit_text=run(['docker','wait',bootstrap_container],timeout=110,check=False)
            if not ok:
                raise RuntimeError('docker wait failed for scoped bootstrap container')
            try:
                bootstrap_exit=int(exit_text.strip())
            except (TypeError,ValueError) as ex:
                raise RuntimeError('invalid docker wait exit code') from ex
            if bootstrap_exit!=0:
                raise RuntimeError('bootstrap exited with code '+str(bootstrap_exit))
        except Exception as bootstrap_exc:
            raise RuntimeError('Phase59 bootstrap failed: '+str(bootstrap_exc)[:300]) from bootstrap_exc
        finally:
            # Inspect BEFORE cleanup, also on successful completion.
            ok,state_text=run(['docker','inspect','--format',
                '{{json .State}}',bootstrap_container],timeout=15,check=False)
            if ok:
                try:
                    state=json.loads(state_text)
                    result['bootstrap_diagnostics']={
                        'exit_code':state.get('ExitCode'),
                        'oom_killed':state.get('OOMKilled'),
                        'error':str(state.get('Error') or '')[:200],
                        'status':state.get('Status'),
                        'finished_at':state.get('FinishedAt')}
                except (ValueError,TypeError):
                    result['bootstrap_diagnostics']={'state_parse':'INVALID'}
            else:
                result['bootstrap_diagnostics']={'inspect':'UNAVAILABLE'}
            # Cleanup only uniquely named disposable bootstrap container.
            run(['docker','rm','-f',bootstrap_container],timeout=20,check=False)
            bootstrap_container=None
        print('PASS PHASE59_HTTP_BOOTSTRAP',flush=True)
        current_stage='phase60_schema_bootstrap'
        compose('run','--rm','--no-deps','--entrypoint','/opt/patroni-venv/bin/python','apphttp','/opt/phase60/bootstrap.py',timeout=65)
        print('PASS PHASE60_DISPOSABLE_SCHEMA_BOOTSTRAP',flush=True)
        current_stage='phase61_schema_bootstrap'
        compose('run','--rm','--no-deps','--entrypoint','/opt/patroni-venv/bin/python','apphttp','/opt/phase61/bootstrap.py',timeout=65)
        print('PASS PHASE61_DISPOSABLE_SCHEMA_BOOTSTRAP',flush=True)
        current_stage='http_service_startup'
        compose('up','-d','apphttp',timeout=60)
        # Do not assume detached Compose startup means that the HTTP process
        # survived. Observe its container state before trying any docker exec.
        current_stage='http_service_health'
        def http_container_state():
            ok, cid=compose('ps','-q','apphttp',timeout=15,check=False)
            if not ok or not cid.strip():
                return {'status':'missing','exit_code':None,'oom_killed':None}
            ok, raw=run(['docker','inspect','--format','{{json .State}}',cid.strip()],timeout=15,check=False)
            if not ok:
                return {'status':'inspect_failed','exit_code':None,'oom_killed':None}
            try:
                st=json.loads(raw)
                return {'status':st.get('Status'), 'exit_code':st.get('ExitCode'),
                        'oom_killed':st.get('OOMKilled'), 'error':str(st.get('Error') or '')[:120]}
            except (ValueError,TypeError):
                return {'status':'invalid_state','exit_code':None,'oom_killed':None}
        # The ephemeral TLS certificate is created by the long-running HTTP
        # process. Readiness is subsequently verified by the real HTTPS probe.
        time.sleep(2)
        http_state=http_container_state()
        result['http_service_diagnostics']=http_state
        if http_state['status']!='running':
            raise RuntimeError('HTTP service exited before probe: '+json.dumps(http_state))
        current_stage='http_probe_before'
        try:
            compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase59/http_probe.py','pre',timeout=110)
        except RuntimeError as probe_exc:
            result['http_service_diagnostics']=http_container_state()
            raise RuntimeError('HTTP pre-probe failed; service_state='+
                json.dumps(result['http_service_diagnostics'])+'; '+str(probe_exc)) from probe_exc
        result['http_before']='PASS'
        current_stage='phase60_before'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase60/http_probe.py','pre',timeout=150)
        result['phase60_before']='PASS'
        current_stage='phase61_before'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase61/http_probe.py','pre',timeout=100)
        result['phase61_before']='PASS'
        # Async replication: preverify both acknowledged Phase61 rows on the
        # candidate standby before SIGKILL. This does not prove RPO=0 generally.
        current_stage='phase60_preverify_committed_rows_on_standby'
        wait_query(standby,'SELECT count(*) FROM phase60_test_writes','2',seconds=100)
        result['phase60_preverified_rows']=2
        current_stage='phase61_preverify_lost_ack_commits_on_standby'
        wait_query(standby,'SELECT count(*) FROM phase61_test_writes','2',seconds=100)
        result['phase61_preverified_rows']=2
        print('PASS PHASE61_PREVERIFIED_LOST_ACK_COMMITS_ON_REPLICA',flush=True)
        print('PASS PHASE60_PREVERIFIED_COMMITTED_ROWS_ON_REPLICA',flush=True)
        print('PASS PHASE59_REAL_HTTP_AUTH_AND_TENANCY_BEFORE_FAILOVER',flush=True)
        result['forced_rls']='PRE_PROMOTION_PASS'
        # Phase62: independent, acknowledged-write durability observations.
        # All inserts below return successfully BEFORE the primary is killed.
        # We never interpret standby preverification as an RPO=0 guarantee.
        current_stage='phase62_create_disposable_ledger'
        pg(primary,"CREATE TABLE phase62_rpo_samples(sample_id text PRIMARY KEY, cohort text NOT NULL CHECK (cohort IN ('verified','unverified')))")
        # The synchronous branch must be verifiably active BEFORE inserting
        # acknowledged sample writes, never just requested in a config file.
        current_stage='phase64_strict_config_validation'
        strict=args.mode=='strict'
        payload=json.dumps({'synchronous_mode':True,'synchronous_mode_strict':strict,'synchronous_node_count':1})
        code=('import urllib.request; data='+repr(payload)+'.encode(); '
              'req=urllib.request.Request("http://127.0.0.1:8008/config",'
              'data=data,method="PATCH",headers={"Content-Type":"application/json"}); '
              'res=urllib.request.urlopen(req,timeout=6); '
              'print(res.status); print(res.read().decode())')
        _,response=compose('exec','-T',primary,'/opt/patroni-venv/bin/python','-c',code,timeout=18)
        if not response.splitlines() or response.splitlines()[0] not in ('200','202'):
            raise RuntimeError('Patroni synchronous configuration PATCH rejected')
        deadline=time.monotonic()+120
        while time.monotonic()<deadline:
            try:
                names=pg(primary,'SHOW synchronous_standby_names').strip()
                state=pg(primary,"SELECT sync_state FROM pg_stat_replication WHERE application_name='"+standby+"'").strip()
                if names and state=='sync':break
            except RuntimeError:pass
            time.sleep(3)
        else:raise RuntimeError('effective synchronous replication not active')
        config_code=('import json,urllib.request; '
             'r=urllib.request.urlopen("http://127.0.0.1:8008/config",timeout=6); '
             'd=json.load(r);print(json.dumps(d))')
        _,rawconfig=compose('exec','-T',primary,'/opt/patroni-venv/bin/python','-c',config_code,timeout=18)
        config=json.loads(rawconfig)
        if config.get('synchronous_mode') is not True or config.get('synchronous_mode_strict') is not strict:
            raise RuntimeError('effective Patroni strict configuration mismatched requested mode')
        result['phase64_sync_config_verified']=True
        result['phase64_sync_state_before_loss']=state
        result['phase64_sync_standby_names_before_loss']=names
        result['phase64_synchronous_commit']=pg(primary,'SHOW synchronous_commit')
        if result['phase64_synchronous_commit'] not in ('on','remote_apply','remote_write'):
            raise RuntimeError('invalid synchronous_commit configuration')
        result['phase64_configuration']='PASS'
        print('PASS PHASE64_EFFECTIVE_'+args.mode.upper()+'_CONFIGURATION',flush=True)
        current_stage='phase64_test_table'
        pg(primary,"CREATE TABLE phase64_guard(sample_id text PRIMARY KEY, cohort text NOT NULL)")
        current_stage='phase64_remove_standby'
        stopped=time.monotonic()
        compose('kill','-s','SIGKILL',standby,timeout=30)
        # Do not use maintenance SQL to mutate Patroni's HA configuration after loss.
        # Attempt exactly one client-side acknowledged write and observe its fate.
        result['phase64_standby_loss']='PASS'
        current_stage='phase64_pending_commit'
        marker='p64-'+secrets.token_hex(12)
        sql="SET statement_timeout='180s'; INSERT INTO phase64_guard(sample_id,cohort) VALUES ('"+marker+"','"+args.mode+"')"
        cmd=command+['exec','-T','-u','postgres',primary,'psql','-X','-v','ON_ERROR_STOP=1',
                        '-h','/tmp','-U','postgres','-d','postgres','-At','-c',sql]
        pending=subprocess.Popen(cmd,cwd=str(ROOT),env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            if strict:
                # Verify that the write is actually held in PostgreSQL synchronous
                # replication wait, not just a slow container invocation.
                deadline=time.monotonic()+45
                observed=False
                while time.monotonic()<deadline:
                    if pending.poll() is not None:
                        out,err=pending.communicate(timeout=3)
                        raise RuntimeError('strict commit returned while standby was down: '+(err or out)[-250:])
                    try:
                        raw=pg(primary,"SELECT count(*) FROM pg_stat_activity WHERE wait_event='SyncRep' AND query LIKE '%INSERT INTO phase64_guard%'",db='postgres')
                        if raw.strip() not in ('','0'):
                            observed=True;break
                    except RuntimeError:pass
                    time.sleep(1)
                if not observed:raise RuntimeError('strict commit never observed blocked on SyncRep')
                time.sleep(5)
                if pending.poll() is not None:
                    raise RuntimeError('strict commit unexpectedly completed before replica recovery')
                result['phase64_strict_block_observed']='PASS'
                print('PASS PHASE64_STRICT_COMMIT_BLOCKED_ON_SYNCREP',flush=True)
            else:
                # Patroni non-strict may need its DCS leader loop to clear the
                # designated synchronous standby. This is degraded durability.
                deadline=time.monotonic()+105
                while pending.poll() is None and time.monotonic()<deadline:time.sleep(1)
                if pending.poll() is None:raise RuntimeError('relaxed mode did not unblock writes within observation window')
                out,err=pending.communicate(timeout=3)
                if pending.returncode!=0:raise RuntimeError('relaxed commit failed: '+(err or out)[-350:])
                result['phase64_relaxed_commit_while_standby_down']='PASS'
                result['phase64_degraded_ack_latency_seconds']=round(time.monotonic()-stopped,3)
                print('PASS PHASE64_RELAXED_DEGRADED_WRITE_ACK',flush=True)
            current_stage='phase64_restore_standby'
            compose('up','-d',standby,timeout=90)
            wait_query(standby,'SELECT pg_is_in_recovery()','t',seconds=150)
            wait_query(standby,"SELECT count(*) FROM pg_stat_wal_receiver WHERE status='streaming'",'1',seconds=150)
            if strict:
                deadline=time.monotonic()+120
                while pending.poll() is None and time.monotonic()<deadline:time.sleep(1)
                if pending.poll() is None:raise RuntimeError('strict blocked commit did not finish after standby recovery')
                out,err=pending.communicate(timeout=3)
                if pending.returncode!=0:raise RuntimeError('strict commit did not succeed: '+(err or out)[-350:])
                result['phase64_strict_commit_after_recovery']='PASS'
                result['phase64_strict_ack_latency_seconds']=round(time.monotonic()-stopped,3)
                print('PASS PHASE64_STRICT_COMMIT_RELEASED_AFTER_RECOVERY',flush=True)
            wait_query(primary,"SELECT count(*) FROM phase64_guard WHERE sample_id='"+marker+"'",'1',seconds=60)
            wait_query(standby,"SELECT count(*) FROM phase64_guard WHERE sample_id='"+marker+"'",'1',seconds=120)
            # Require streaming/sync state to return for BOTH lab modes.
            deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                try:
                    state=pg(primary,"SELECT sync_state FROM pg_stat_replication WHERE application_name='"+standby+"'").strip()
                    if state=='sync':break
                except RuntimeError:pass
                time.sleep(2)
            else:raise RuntimeError('replica did not return as synchronous standby')
            result['phase64_recovered_sync_state']=state
            result['phase64_unique_write_verified']='PASS'
            result['phase64_standby_restore']='PASS'
            result['phase64_complete']='PASS'
            result['rpo_seconds']=None
            print('PHASE64_STANDBY_LOSS: PASS mode='+args.mode,flush=True)
        finally:
            if pending.poll() is None:
                pending.kill()
                try:pending.communicate(timeout=5)
                except subprocess.TimeoutExpired:pass
    except Exception as exc:
        result['failed_stage']=current_stage
        result['errors'].append(str(exc))
        print('PHASE64_STANDBY_LOSS: BLOCKED mode='+args.mode+'\nERROR: '+str(exc),flush=True)
    finally:
        if started and project and env:
            try:run(['docker','compose','-p',project,'-f',str(COMPOSE),'down','-v','--remove-orphans'],env=env,timeout=90)
            except Exception as ex:result['errors'].append('cleanup: '+str(ex))
        report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print('PHASE64_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(report),flush=True)
    requirements=['phase64_configuration','phase64_standby_loss','phase64_standby_restore','phase64_unique_write_verified','phase64_complete']
    return 0 if result.get('phase64_sync_config_verified') and all(result.get(k)=='PASS' for k in requirements) and not result['errors'] else 1

if __name__=='__main__':sys.exit(main())
