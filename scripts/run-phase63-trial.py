#!/usr/bin/env python3
"""Phase63 opt-in per-trial async/sync comparison; isolated Docker laboratory.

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
REPORT_ROOT=ROOT/'milestones/phase63/local-reports'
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
    ap.add_argument('--mode',choices=('asynchronous','synchronous'),required=True)
    ap.add_argument('--trial-id',required=True,help='safe unique identifier, a-z A-Z 0-9 hyphen underscore')
    args=ap.parse_args(argv)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}',args.trial_id):ap.error('invalid --trial-id')
    report=REPORT_ROOT/(args.trial_id+'.json')
    result={'phase':63,'trial_id':args.trial_id,'phase63_requested_mode':args.mode,'phase63_sync_config_verified':False,'phase63_configuration':'NOT_RUN','utc':dt.datetime.now(dt.timezone.utc).isoformat(),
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
        current_stage='phase63_replication_mode_validation'
        if args.mode=='synchronous':
            payload=json.dumps({'synchronous_mode':True,
                                'synchronous_mode_strict':False,
                                'synchronous_node_count':1})
            code=('import urllib.request; data='+repr(payload)+'.encode(); '
                  'req=urllib.request.Request("http://127.0.0.1:8008/config",'
                  'data=data,method="PATCH",headers={"Content-Type":"application/json"}); '
                  'res=urllib.request.urlopen(req,timeout=6); '
                  'print(res.status); print(res.read().decode())')
            _,response=compose('exec','-T',primary,'/opt/patroni-venv/bin/python',
                               '-c',code,timeout=18)
            if not response.splitlines() or response.splitlines()[0] not in ('200','202'):
                raise RuntimeError('Patroni synchronous mode PATCH rejected')
            deadline=time.monotonic()+100
            while time.monotonic()<deadline:
                try:
                    names=pg(primary,'SHOW synchronous_standby_names').strip()
                    state=pg(primary,"SELECT sync_state FROM pg_stat_replication WHERE application_name='"+standby+"'").strip()
                    if names and state=='sync':break
                except RuntimeError:pass
                time.sleep(3)
            else:
                raise RuntimeError('synchronous replication was not active/verified in PostgreSQL')
            # Read and verify effective Patroni dynamic configuration too.
            config_code=('import json,urllib.request; '
                         'r=urllib.request.urlopen("http://127.0.0.1:8008/config",timeout=6); '
                         'd=json.load(r);print(json.dumps(d))')
            _,rawconfig=compose('exec','-T',primary,'/opt/patroni-venv/bin/python',
                                '-c',config_code,timeout=18)
            config=json.loads(rawconfig)
            if config.get('synchronous_mode') is not True or config.get('synchronous_mode_strict') is not False:
                raise RuntimeError('Patroni synchronous mode config not effective')
            result['phase63_sync_config_verified']=True
            result['phase63_sync_state']=state
        else:
            names=pg(primary,'SHOW synchronous_standby_names').strip()
            if names:
                raise RuntimeError('asynchronous trial unexpectedly has synchronous standby')
            result['phase63_sync_config_verified']=True
            result['phase63_sync_state']='async'
        result['phase62_sync_standby_names']=names
        result['phase62_sync_commit']=pg(primary,'SHOW synchronous_commit')
        if result['phase62_sync_commit'] not in ('on','remote_write','remote_apply'):
            raise RuntimeError('synchronous_commit is not enabled for sample commits')
        result['phase63_configuration']='PASS'
        print('PASS PHASE63_EFFECTIVE_'+args.mode.upper()+'_CONFIGURATION',flush=True)
        verified_ids=[token+'-v-'+str(i) for i in range(8)]
        unverified_ids=[token+'-u-'+str(i) for i in range(8)]
        def insert_ids(ids,cohort):
            values=','.join("('"+identifier+"','"+cohort+"')" for identifier in ids)
            pg(primary,'INSERT INTO phase62_rpo_samples(sample_id,cohort) VALUES '+values)
        def sql_ids(service):
            raw=pg(service,'SELECT sample_id FROM phase62_rpo_samples ORDER BY sample_id')
            return set(raw.splitlines()) if raw else set()
        def lsn_snapshot(label):
            # pg_stat_replication.replay_lsn describes standby replay position
            # at observation time; byte lag is NOT time lag or time-based RPO.
            sql=("SELECT COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(),replay_lsn)::bigint,-1) "
                 "FROM pg_stat_replication WHERE state='streaming' ORDER BY pid LIMIT 1")
            raw=pg(primary,sql)
            if not raw or not re.fullmatch(r'-?\d+',raw.strip()):
                raise RuntimeError('Phase62 LSN observation unavailable for '+label)
            lag=int(raw.strip())
            if lag<0:raise RuntimeError('Invalid negative WAL lag observation')
            return {'label':label,'wal_replay_gap_bytes':lag,'utc':dt.datetime.now(dt.timezone.utc).isoformat()}
        insert_ids(verified_ids,'verified')
        wait_query(standby,"SELECT count(*) FROM phase62_rpo_samples WHERE cohort='verified'",'8',seconds=90)
        samples=[lsn_snapshot('after_verified_replay')]
        # A second acknowledged cohort is deliberately NOT preverified.
        # It might or might not be lost, depending on replication timing.
        current_stage='phase62_create_unverified_acknowledged_cohort'
        prekill_replica_ids=sql_ids(standby)  # observation BEFORE risky cohort, no extra standby wait afterward
        insert_ids(unverified_ids,'unverified')
        samples.append(lsn_snapshot('after_unverified_acknowledged_commit'))
        acknowledged_ids=set(verified_ids+unverified_ids)
        primary_ids=sql_ids(primary)
        if primary_ids!=acknowledged_ids:
            raise RuntimeError('Phase62 primary ledger does not match acknowledged writes')
        if not set(verified_ids).issubset(prekill_replica_ids):
            raise RuntimeError('Preverified durable cohort absent on standby')
        result['phase62_lsn_samples']=samples
        result['phase62_lsn_sampling']='PASS'
        result['phase62_acknowledged_rows']=len(acknowledged_ids)
        result['phase62_preverified_rows']=len(verified_ids)
        result['phase62_replica_observed_before_kill']=len(prekill_replica_ids)
        print('PASS PHASE63_REPLICATION_LSN_SAMPLING',flush=True)
        start=time.monotonic()
        current_stage='forced_primary_failure' 
        compose('kill','-s','SIGKILL',primary,timeout=25)
        current_stage='http_probe_during'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase59/http_probe.py','during',timeout=30)
        result['http_during']='PASS'
        current_stage='phase60_during'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase60/http_probe.py','during',timeout=55)
        result['phase60_during']='PASS'
        current_stage='phase61_during'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase61/http_probe.py','during',timeout=55)
        result['phase61_during']='PASS'
        print('PASS PHASE59_READINESS_RESPONSE_DURING_FAILOVER',flush=True)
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
        current_stage='phase62_reconcile_acknowledged_writes'
        postpromotion_ids=sql_ids(standby)
        outcome=reconcile_acknowledged(acknowledged_ids,verified_ids,postpromotion_ids)
        result['phase62_promoted_rows']=outcome['promoted_rows']
        result['phase62_observed_lost_acknowledged_rows']=outcome['lost_acknowledged_rows']
        result['phase62_observed_lost_unverified_rows']=outcome['lost_unverified_rows']
        result['phase62_loss_observation']=outcome['loss_observation']
        result['phase62_rpo_seconds']=None
        result['phase62_rpo_proven']='NOT_PROVEN'
        result['phase62_reconciliation']='PASS'
        print('PASS PHASE62_ACKNOWLEDGED_WRITE_RECONCILIATION',flush=True)
        if outcome['lost_acknowledged_rows']:print('PHASE62_ASYNC_LOSS_OBSERVED count='+str(outcome['lost_acknowledged_rows']),flush=True)
        else:print('PHASE62_NO_LOSS_OBSERVED_IN_THIS_TRIAL',flush=True)
        if pg(standby,'SELECT marker FROM failover_markers')!=marker:
            raise RuntimeError('preverified replicated marker absent after failover')
        check_rls(standby)
        pg(standby,"INSERT INTO failover_markers VALUES ('new-primary-write')")
        # A fresh client TCP session must traverse the SAME stable proxy address.
        wait_proxy("SELECT marker FROM failover_markers WHERE marker='"+marker+"'",marker)
        wait_proxy("SELECT pg_is_in_recovery()",'False')
        wait_proxy("SELECT marker FROM failover_markers WHERE marker='new-primary-write'",'new-primary-write')
        wait_proxy("INSERT INTO failover_markers VALUES ('proxy-reconnect-write') RETURNING marker",'proxy-reconnect-write')
        result['client_reconnection']='PASS'
        result['client_rto_seconds']=round(time.monotonic()-start,3)
        result['client_rto_scope']='Docker kill to verified new successful client connection via internal proxy'
        print('PASS PHASE57_PROXY_CLIENT_RECONNECT_AFTER_FAILOVER',flush=True)
        compose('run','--rm','--no-deps','appclient','after',timeout=90)
        result['application_after']='PASS'
        print('PASS PHASE58_APPLICATION_RECONNECT_AFTER_FAILOVER',flush=True)
        current_stage='http_probe_after'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase59/http_probe.py','after',timeout=115)
        result['http_after']='PASS'
        current_stage='phase60_after'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase60/http_probe.py','after',timeout=90)
        result['phase60_after']='PASS'
        current_stage='phase61_after'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase61/http_probe.py','after',timeout=90)
        result['phase61_after']='PASS'
        current_stage='phase61_post_failover_row_integrity'
        wait_query(standby,'SELECT count(*) FROM phase61_test_writes','6',seconds=50)
        result['phase61_post_failover_rows']=6
        current_stage='phase60_post_failover_row_integrity'
        wait_query(standby,'SELECT count(*) FROM phase60_test_writes','4',seconds=50)
        result['phase60_post_failover_rows']=4
        print('PASS PHASE60_POST_FAILOVER_ONE_ROW_PER_TENANT_AND_KEY',flush=True)
        print('PASS PHASE59_REAL_HTTP_PERSISTED_SESSIONS_AFTER_FAILOVER',flush=True)
        # Confirm the killed primary is still stopped BEFORE explicitly restarting it.
        ok,oldrunning=compose('ps','--status','running','--services',check=False)
        if not ok or primary in oldrunning.splitlines():
            raise RuntimeError('old primary unexpectedly running before the rejoin test')
        print('PASS PHASE57_PRE_REJOIN_OLD_PRIMARY_STOPPED',flush=True)
        # Restart ONLY the previously killed, uniquely scoped lab member.
        compose('start',primary,timeout=90)
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            state=patroni(primary)
            if state and state.get('state')=='running' and state.get('role') in ('replica','standby'):
                try:
                    if pg(primary,'SELECT pg_is_in_recovery()')=='t':break
                except RuntimeError:pass
            time.sleep(3)
        else:raise RuntimeError('previous primary did not rejoin as replica')
        # Confirm the second node remains unique primary and old node is read-only.
        if patroni(standby).get('role') not in ('leader','primary','master'):
            raise RuntimeError('new primary unexpectedly lost leadership')
        if pg(primary,"SELECT marker FROM failover_markers WHERE marker='new-primary-write'")!='new-primary-write':
            raise RuntimeError('rejoined replica lacks post-promotion write')
        if pg(primary,"SELECT marker FROM failover_markers WHERE marker='proxy-reconnect-write'")!='proxy-reconnect-write':
            raise RuntimeError('rejoined replica lacks proxy client write')
        check_rls(primary)
        wait_query(standby,"SELECT count(*) FROM pg_stat_replication WHERE state='streaming'",'1')
        compose('run','--rm','--no-deps','appclient','rejoin',timeout=90)
        result['application_rejoin']='PASS'
        print('PASS PHASE58_APP_EVENT_CHAIN_AND_RLS_AFTER_REJOIN',flush=True)
        # Inspect both tenant keys BEFORE the Phase59 rejoin probe revokes tenant A's session.
        current_stage='phase60_rejoin'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase60/http_probe.py','rejoin',timeout=85)
        result['phase60_rejoin']='PASS'
        current_stage='phase61_rejoin'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase61/http_probe.py','rejoin',timeout=85)
        result['phase61_rejoin']='PASS'
        current_stage='http_probe_rejoin'
        compose('exec','-T','apphttp','/opt/patroni-venv/bin/python','/opt/phase59/http_probe.py','rejoin',timeout=115)
        result['http_rejoin']='PASS'
        print('PASS PHASE59_HTTP_LOGOUT_AND_SESSION_REVOCATION_AFTER_REJOIN',flush=True)
        result['rejoin']='PASS'
        print('PASS PHASE57_OLD_PRIMARY_REJOINS_AS_REPLICA',flush=True)
        # Both nodes should now run, with exactly one primary. A running old node
        # is EXPECTED here because it successfully rejoined as a replica.
        restored={n:patroni(n) for n in ('pg1','pg2')}
        if not all(st and st.get('state')=='running' for st in restored.values()):
            raise RuntimeError('one or more Patroni nodes not running after rejoin: '+str(restored))
        final_primary, final_standby=validate_roles({n:st['role'] for n,st in restored.items()})
        if (final_primary,final_standby)!=(standby,primary):
            raise RuntimeError('unexpected roles after rejoin: '+str(restored))
        result['automatic_failover']='PASS';result['forced_rls']='PASS'
        print('PASS PHASE57_AUTOMATIC_FAILOVER_AND_WRITABLE_STANDBY',flush=True)
        print('PASS PHASE57_POST_PROMOTION_FORCED_RLS_AND_MARKER',flush=True)
        result['phase62_durability']='PASS'
        result['application_http_e2e']='PASS'
        print('PHASE63_TRIAL: PASS mode='+args.mode+'\nPHASE63_HA: NOT_PROVEN\nPRODUCTION: BLOCKED',flush=True)
    except Exception as exc:
        result['failed_stage']=current_stage
        result['errors'].append(str(exc))
        print('PHASE63_TRIAL: BLOCKED mode='+args.mode+'\nPHASE63_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nERROR: '+str(exc),flush=True)
    finally:
        if started and project and env:
            # Cleanup only project-local disposable containers, networks and volumes.
            try:run(['docker','compose','-p',project,'-f',str(COMPOSE),'down','-v','--remove-orphans'],
                env=env,timeout=90)
            except Exception as ex:result['errors'].append('cleanup: '+str(ex))
        report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print('REPORT: '+str(report),flush=True)
    return 0 if result['phase63_configuration']=='PASS' and result['phase63_sync_config_verified'] and all(result[k]=='PASS' for k in ('automatic_failover','rejoin','client_reconnection','application_before','application_after','application_rejoin','http_before','http_during','http_after','http_rejoin','application_http_e2e','phase60_before','phase60_during','phase60_after','phase60_rejoin','phase61_before','phase61_during','phase61_after','phase61_rejoin','phase62_durability','phase62_lsn_sampling','phase62_reconciliation')) and not result['errors'] else 1

if __name__=='__main__':sys.exit(main())
