#!/usr/bin/env python3
"""Phase65 primary-network partition and observed write fencing, isolated Docker laboratory.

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
REPORT_ROOT=ROOT/'milestones/phase65/local-reports'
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
    ap.add_argument('--mode',choices=('primary-partition',),default='primary-partition')
    ap.add_argument('--trial-id',required=True,help='safe unique identifier, a-z A-Z 0-9 hyphen underscore')
    args=ap.parse_args(argv)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}',args.trial_id):ap.error('invalid --trial-id')
    report=REPORT_ROOT/(args.trial_id+'.json')
    result={'phase':65,'trial_id':args.trial_id,'phase65_mode':args.mode,'phase65_network_isolation':'NOT_RUN','phase65_old_primary_fencing':'NOT_RUN','phase65_new_primary_write':'NOT_RUN','phase65_rejoin':'NOT_RUN','utc':dt.datetime.now(dt.timezone.utc).isoformat(),
       'patroni':'NOT_RUN','replication':'NOT_RUN','automatic_failover':'NOT_RUN',
       'forced_rls':'NOT_RUN','etcd_quorum':'NOT_RUN','rejoin':'NOT_RUN',
       'independent_hosts':False,'external_fencing':False,'client_reconnection':'NOT_RUN',
       'rpo_seconds':None,'rto_seconds':None,'client_rto_seconds':None,'ha':'NOT_PROVEN','application_before':'NOT_RUN','application_after':'NOT_RUN','application_rejoin':'NOT_RUN','application_http_e2e':'NOT_RUN','http_before':'NOT_RUN','http_during':'NOT_RUN','http_after':'NOT_RUN','http_rejoin':'NOT_RUN','phase60_before':'NOT_RUN','phase60_during':'NOT_RUN','phase60_after':'NOT_RUN','phase60_rejoin':'NOT_RUN','phase61_before':'NOT_RUN','phase61_during':'NOT_RUN','phase61_after':'NOT_RUN','phase61_rejoin':'NOT_RUN','phase62_durability':'NOT_RUN','phase62_lsn_sampling':'NOT_RUN','phase62_reconciliation':'NOT_RUN','phase62_rpo_proven':'NOT_PROVEN','phase62_mode':'asynchronous',
       'production':'BLOCKED','production_ready':False,'errors':[],
       'scope':'disposable-single-docker-host-3-etcd-2-patroni-postgres-1-proxy-no-published-ports',
       'limitations':['Only one Docker host; not multi-host/high availability proof',
         'etcd traffic uses HTTP and Patroni REST is private lab HTTP, no mTLS/RBAC',
         'No independent STONITH; single-host Docker network disconnection is only a lab partition',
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
        current_stage='phase65_before_partition'
        wait_query(standby,'SELECT count(*) FROM phase61_test_writes','2',seconds=100)
        partition_marker='p65-'+secrets.token_hex(12)
        pg(primary,"CREATE TABLE phase65_partition_events(sample_id text PRIMARY KEY, note text NOT NULL)")
        pg(primary,"INSERT INTO phase65_partition_events VALUES ('"+partition_marker+"','baseline')")
        wait_query(standby,"SELECT count(*) FROM phase65_partition_events WHERE sample_id='"+partition_marker+"'",'1',seconds=100)
        old_primary=primary
        promoted=standby
        result['phase65_prepartition_primary']=old_primary
        result['phase65_candidate']=promoted
        # Resolve exact, uniquely scoped container + network; no host-level firewall mutation.
        ok,primary_cid=compose('ps','-q',old_primary,timeout=15)
        if not primary_cid.strip():raise RuntimeError('primary container ID missing')
        primary_cid=primary_cid.strip()
        _,network_json=run(['docker','inspect','--format','{{json .NetworkSettings.Networks}}',primary_cid],timeout=15)
        networks=json.loads(network_json)
        scoped=[n for n in networks if n.startswith(project+'_')]
        if len(scoped)!=1 or len(networks)!=1:raise RuntimeError('refusing unscoped or multi-network isolation')
        network=scoped[0]
        _,inspect_label=run(['docker','inspect','--format','{{index .Config.Labels "com.docker.compose.project"}}',primary_cid])
        if inspect_label!=project:raise RuntimeError('primary compose project label mismatch')
        result['phase65_scoped_network']=network
        result['phase65_isolated_service']=old_primary
        current_stage='phase65_disconnect_old_primary'
        run(['docker','network','disconnect','-f',network,primary_cid],timeout=25)
        isolated=True
        _,remaining=run(['docker','inspect','--format','{{json .NetworkSettings.Networks}}',primary_cid],timeout=15)
        if json.loads(remaining):raise RuntimeError('primary still attached to a network after forced disconnection')
        result['phase65_network_isolation']='PASS'
        print('PASS PHASE65_SCOPED_PRIMARY_NETWORK_PARTITION',flush=True)
        # Verify quorum is *still present* in the majority partition.
        current_stage='phase65_majority_quorum'
        ok,_=compose('exec','-T','etcd2','/usr/local/bin/etcdctl','--endpoints=http://etcd2:2379',
                     'endpoint','health',timeout=15,check=False)
        if not ok:raise RuntimeError('majority etcd unhealthy during primary partition')
        result['phase65_majority_quorum']='PASS'
        print('PASS PHASE65_ETCD_MAJORITY_SURVIVES',flush=True)
        current_stage='phase65_wait_for_promotion'
        deadline=time.monotonic()+135
        observed=[]
        while time.monotonic()<deadline:
            state=patroni(promoted)
            old_state=patroni(old_primary)
            observed.append({'seconds_since_partition':round(135-(deadline-time.monotonic()),2),
                             'candidate':state.get('role') if state else None,
                             'old':old_state.get('role') if old_state else None})
            if state and state.get('role') in ('master','primary') and state.get('state')=='running':
                break
            time.sleep(2)
        else:raise RuntimeError('standby did not promote within bounded observation')
        result['phase65_role_observations']=observed[-30:]
        # Explicitly examine old primary via docker exec (works despite network isolation).
        # A read-only 'SELECT pg_is_in_recovery()' proves read-only if true; a
        # failed query alone is not sufficient, so inspect Patroni state as well.
        current_stage='phase65_old_primary_write_fencing'
        # A leftover Unix socket is NOT proof that postmaster is alive. Equally,
        # a failed SQL connection is NOT proof of fencing. Verify SQL recovery
        # status OR PostgreSQL's own postmaster status with bounded retries.
        fencing_deadline=time.monotonic()+55
        fencing_observations=[]
        while time.monotonic()<fencing_deadline:
            old_state=patroni(old_primary)
            if old_state and old_state.get('role') in ('master','primary') and old_state.get('state')=='running':
                raise RuntimeError('old primary retains Patroni writable role after new promotion')
            ok,old_recovery=compose('exec','-T','-u','postgres',old_primary,'psql','-X','-v','ON_ERROR_STOP=1',
                             '-h','/tmp','-U','postgres','-d','postgres','-At','-c','SELECT pg_is_in_recovery()',timeout=18,check=False)
            if ok:
                if old_recovery.strip() not in ('t','true'):
                    raise RuntimeError('old primary PostgreSQL still writable after candidate promotion')
                result['phase65_old_primary_fencing_evidence']='postgres_in_recovery'
                break
            # PostgreSQL's own pg_ctl checks the actual postmaster process for
            # this isolated container's known PGDATA, not the leftover socket.
            stopped,ctl_out=compose('exec','-T','-u','postgres',old_primary,
                                   '/usr/local/bin/pg_ctl','-D','/var/lib/postgresql/data/pgdata',
                                   'status',timeout=14,check=False)
            observation={'patroni_role':old_state.get('role') if old_state else None,
                         'pg_ctl_exit_status_zero':stopped,
                         'pg_ctl_status':ctl_out[:180]}
            fencing_observations.append(observation)
            if not stopped and 'no server running' in ctl_out.lower():
                # pg_ctl returned definitive server-not-running evidence.
                # SQL is also unavailable, so no reachable old writer exists
                # in the controlled isolated container at this sampling point.
                result['phase65_old_primary_fencing_evidence']='pg_ctl_no_server_running'
                break
            time.sleep(2)
        else:
            result['phase65_fencing_observations']=fencing_observations[-8:]
            raise RuntimeError('old primary not conclusively fenced: SQL unavailable but pg_ctl did not establish postmaster shutdown')
        result['phase65_fencing_observations']=fencing_observations[-8:]
        result['phase65_old_primary_fencing']='PASS'
        print('PASS PHASE65_OLD_PRIMARY_NOT_WRITABLE_AFTER_PROMOTION',flush=True)
        current_stage='phase65_new_primary_write'
        # The candidate must be primary and writable through the actual client proxy.
        wait_proxy('SELECT pg_is_in_recovery()','False',seconds=100)
        token2='p65-new-'+secrets.token_hex(12)
        pg(promoted,"INSERT INTO phase65_partition_events VALUES ('"+token2+"','after-promotion')")
        wait_query(promoted,"SELECT count(*) FROM phase65_partition_events WHERE sample_id='"+token2+"'",'1',seconds=40)
        result['phase65_new_primary_write']='PASS'
        print('PASS PHASE65_PROMOTED_PRIMARY_WRITABLE',flush=True)
        current_stage='phase65_restore_partition'
        # Restore the same project-scoped internal network, including DNS alias.
        run(['docker','network','connect','--alias',old_primary,network,primary_cid],timeout=25)
        isolated=False
        # Patroni is responsible for safe rejoin; never manually promote old primary.
        deadline=time.monotonic()+160
        while time.monotonic()<deadline:
            try:
                current=patroni(old_primary)
                if current and current.get('role')=='replica' and current.get('state')=='running' and pg(old_primary,'SELECT pg_is_in_recovery()')=='t':
                    break
            except RuntimeError:pass
            time.sleep(3)
        else:raise RuntimeError('old primary failed safe replica rejoin after network restoration')
        wait_query(old_primary,"SELECT count(*) FROM phase65_partition_events WHERE sample_id='"+token2+"'",'1',seconds=100)
        result['phase65_rejoin']='PASS'
        result['phase65_complete']='PASS'
        result['rpo_seconds']=None
        result['phase65_split_brain_guarantee']='NOT_PROVEN'
        print('PASS PHASE65_OLD_PRIMARY_REJOINS_AS_REPLICA',flush=True)
        print('PHASE65_NETWORK_PARTITION_LAB: PASS',flush=True)
    except Exception as exc:
        result['failed_stage']=current_stage
        result['errors'].append(str(exc))
        print('PHASE65_NETWORK_PARTITION_LAB: BLOCKED\nERROR: '+str(exc),flush=True)
    finally:
        if started and project and env:
            # Always limit cleanup to the uniquely generated disposable project.
            try:run(['docker','compose','-p',project,'-f',str(COMPOSE),'down','-v','--remove-orphans'],env=env,timeout=100)
            except Exception as exc:result['errors'].append('cleanup: '+str(exc))
        report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print('PHASE65_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(report),flush=True)
    checks=['phase65_network_isolation','phase65_majority_quorum','phase65_old_primary_fencing',
            'phase65_new_primary_write','phase65_rejoin','phase65_complete']
    return 0 if all(result.get(k)=='PASS' for k in checks) and not result['errors'] else 1

if __name__=='__main__':sys.exit(main())
