#!/usr/bin/env python3
"""Phase54 single-host local signed 2-of-3 quorum gated manual failover drill.

Safety: makes uniquely named local Docker network/containers/volumes; never
reuses external resources; never publishes ports; never restarts fenced primary.
This is NOT production HA, external fencing, automatic election, synchronous
commit, or protection against host failure. All rows are synthetic.
"""
from __future__ import annotations
import argparse,datetime as dt,json,re,secrets,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase52.ha import IMAGE, validate_image_identity,validate_acknowledgements,require_fenced_primary,validate_recovery_state,validate_promoted_state,observed_rpo
from milestones.phase47.sbom import validate_vulnerabilities
from milestones.phase53.guard import assert_no_second_primary
from milestones.phase54.quorum import SimulatedQuorum,validate_acks
REPORT=ROOT/'milestones/phase54/local-reports/phase54-decision.json'
# Phase54 Fix1: independently pinned, operator-verified patched-v2 image.
# Previous phases and their signed evidence remain unchanged.
IMAGE_V2 = 'prooflayer-phase32-postgres:patched-v2'
PINNED_IMAGE_V2_ID = 'sha256:2f345ecec324a8215333f53eb46967eb410063727ad60931d69d0835c6c24bad'

def validate_phase54_image(image_name: str, found: str) -> None:
    if image_name == IMAGE:
        validate_image_identity(found)
    elif image_name == IMAGE_V2:
        if found != PINNED_IMAGE_V2_ID:
            raise ValueError('patched-v2 PostgreSQL image identity changed; refusing Phase54 drill')
    else:
        raise ValueError('unapproved PostgreSQL image')


def log(message): print(message,flush=True)

def command(*argv,stdin=None):
    proc=subprocess.run(list(argv),input=stdin,capture_output=True,check=False)
    if proc.returncode:
        err=proc.stderr.decode('utf8','replace')[-900:]
        raise RuntimeError('command failed ('+str(proc.returncode)+'): '+str(list(argv)[:4])+' '+err)
    return proc.stdout.decode('utf8','replace').strip()

def docker(*args,stdin=None):return command('docker',*args,stdin=stdin)

def sql(container,statement,db='phase54_demo'):
    return docker('exec',container,'psql','-X','-v','ON_ERROR_STOP=1','-U','phase54_admin','-d',db,'-At','-c',statement)

def pg_tcp_ready(container,timeout=100):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        p=subprocess.run(['docker','exec',container,'pg_isready','-h','127.0.0.1','-U','phase54_admin','-d','phase54_demo'],capture_output=True)
        if p.returncode==0:return
        time.sleep(.5)
    raise RuntimeError('final PostgreSQL TCP startup timeout')

def wait_sql(container,statement,expected,timeout=60):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            value=sql(container,statement)
            if value==expected:return
        except RuntimeError:pass
        time.sleep(.5)
    raise RuntimeError('replication/promotion timeout waiting for '+statement[:75])

def check_tenants(container):
    if sql(container,"SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records")!='contract-a,contract-b':
        raise RuntimeError('replicated tenant data mismatch')
    if sql(container,"SELECT relrowsecurity::text||','||relforcerowsecurity::text FROM pg_class WHERE relname='tenant_records'")!='true,true':
        raise RuntimeError('forced RLS missing on standby/promoted server')
    if sql(container,"SELECT count(*) FROM pg_policies WHERE tablename='tenant_records' AND policyname='tenant_guard'")!='1':
        raise RuntimeError('replicated RLS policy missing')
    for tenant, expected in (('A','contract-a'),('B','contract-b')):
        statement=("SET ROLE phase54_reader; SELECT set_config('app.tenant_id','"+tenant+"',false); "
                   "SELECT string_agg(contract_id,',' ORDER BY contract_id) FROM tenant_records;")
        if sql(container,statement).splitlines()[-1]!=expected:
            raise RuntimeError('cross-tenant data exposure '+tenant)

def inspect_container(container):return json.loads(docker('inspect',container)) [0]

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['rehearse'])
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-local-scan',action='store_true')
    ap.add_argument('--ack-fence-primary',action='store_true')
    ap.add_argument('--ack-network-partition',action='store_true')
    ap.add_argument('--ack-quorum-simulation',action='store_true')
    ap.add_argument('--rto-budget-seconds',type=float)
    ap.add_argument('--postgres-image', choices=[IMAGE, IMAGE_V2], default=IMAGE_V2)
    args=ap.parse_args(argv)
    report={'phase':54,'timestamp_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
            'action':args.action,'replication':'BLOCKED','manual_failover':'NOT_RUN', 'quorum':'NOT_RUN', 'partition':'NOT_RUN',
            'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
            'scope':'single-host-local-quorum-simulator-disposable-docker', 'independent_witness':False,'distributed_consensus':False,'automatic_failover':False, 'external_fencing':False,
            'rpo_seconds':None,'rto_seconds':None,'errors':[],
            'limitations':['Three in-process simulated signed voters are NOT independent nodes or distributed consensus',
                           'No etcd/Patroni, durable quorum, external fencing or independent host',
                           'Manual failover only; no automated election or lease revalidation',
                           'Asynchronous streaming: zero data loss is not guaranteed',
                           'No independent hosts, load-balancer redirect, client reconnection, or production SLA',
                           'Synthetic tenants only; never a production database']}
    owned=[]
    try:
        validate_acks(args.ack_disposable,args.ack_local_scan,args.ack_fence_primary,args.ack_network_partition,args.ack_quorum_simulation)
        if args.rto_budget_seconds is not None and args.rto_budget_seconds<=0:
            raise ValueError('RTO budget must be positive')
        selected_image=args.postgres_image
        image_id=docker('image','inspect',selected_image,'--format','{{.Id}}')
        validate_phase54_image(selected_image,image_id)
        report['postgres_image_id']=image_id
        report['postgres_image_tag']=selected_image
        validate_vulnerabilities(json.loads(command('trivy','image','--scanners','vuln','--format','json',selected_image)))
        log('PASS PHASE54_PATCHED_POSTGRES_IMAGE_AND_TRIVY_GATE')
        token=secrets.token_hex(8)
        prefix='prooflayer-p54-'+token
        net=prefix+'-net'; primary=prefix+'-primary'; standby=prefix+'-standby'
        v1=prefix+'-vol1';v2=prefix+'-vol2'
        # Keep resource creation and cleanup under control of a random namespace.
        docker('network','create','--internal','--driver','bridge',net)
        owned.append(('network',net))
        for vol in (v1,v2):
            docker('volume','create',vol);owned.append(('volume',vol))
        password=secrets.token_urlsafe(25); repl_password=secrets.token_urlsafe(26)
        docker('run','-d','--name',primary,'--network',net,'--network-alias','p54primary',
               '--restart','no','--security-opt','no-new-privileges',
               '-e','POSTGRES_USER=phase54_admin','-e','POSTGRES_PASSWORD='+password,
               '-e','POSTGRES_DB=phase54_demo','-v',v1+':/var/lib/postgresql/data',
               selected_image,'-c','wal_level=replica','-c','max_wal_senders=6',
               '-c','max_replication_slots=6','-c','listen_addresses=*')
        owned.append(('container',primary))
        pg_tcp_ready(primary)
        if sql(primary,'SELECT pg_is_in_recovery()')!='f':raise RuntimeError('source is not primary')
        seed_sql = (
            "CREATE ROLE phase54_repl WITH REPLICATION LOGIN PASSWORD '" + repl_password + "';\n"
            "CREATE ROLE phase54_reader NOLOGIN NOBYPASSRLS;\n"
            "CREATE TABLE tenant_records(tenant_id text NOT NULL, contract_id text PRIMARY KEY);\n"
            "INSERT INTO tenant_records VALUES ('A','contract-a'),('B','contract-b');\n"
            "ALTER TABLE tenant_records ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE tenant_records FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY tenant_guard ON tenant_records USING (tenant_id=current_setting('app.tenant_id',true));\n"
            "GRANT USAGE ON SCHEMA public TO phase54_reader;\n"
            "GRANT SELECT ON tenant_records TO phase54_reader;\n"
        )
        docker('exec','-i',primary,'psql','-X','-v','ON_ERROR_STOP=1','-U','phase54_admin',
               '-d','phase54_demo',stdin=seed_sql.encode())
        docker('exec','-i','-u','postgres',primary,'sh','-c',
               'cat >> "$PGDATA/pg_hba.conf"',stdin=b'host replication phase54_repl all scram-sha-256\n')
        if sql(primary,'SELECT pg_reload_conf()')!='t':raise RuntimeError('pg_hba reload refused')
        # Initialise named volume permissions without introducing published ports.
        docker('run','--rm','--network','none','-v',v2+':/var/lib/postgresql/data',
               '--entrypoint','sh',selected_image,'-c',
               'chown postgres:postgres /var/lib/postgresql/data && chmod 700 /var/lib/postgresql/data')
        # Password is a one-time synthetic random secret, visible to local Docker admins.
        docker('run','--rm','--name',prefix+'-basebackup','--network',net,
               '--user','postgres','-e','PGPASSWORD='+repl_password,
               '-v',v2+':/var/lib/postgresql/data','--entrypoint','pg_basebackup',selected_image,
               '-h','p54primary','-p','5432','-U','phase54_repl',
               '-D','/var/lib/postgresql/data','-Fp','-Xs','-R','--no-password')
        # For standby WAL receiver; the .pgpass is only in the disposable volume.
        docker('run','--rm','-i','--network','none','--user','postgres',
               '-v',v2+':/var/lib/postgresql/data','--entrypoint','sh',selected_image,
               '-c','umask 077; cat > /var/lib/postgresql/data/.pgpass',
               stdin=('*:*:*:phase54_repl:'+repl_password+'\n').encode())
        docker('run','-d','--name',standby,'--network',net,'--restart','no',
               '--security-opt','no-new-privileges',
               '-e','PGPASSFILE=/var/lib/postgresql/data/.pgpass',
               '-v',v2+':/var/lib/postgresql/data',selected_image,
               '-c','hot_standby=on','-c','listen_addresses=*')
        owned.append(('container',standby))
        pg_tcp_ready(standby)
        validate_recovery_state(sql(primary,'SELECT pg_is_in_recovery()'),
                                sql(standby,'SELECT pg_is_in_recovery()'))
        wait_sql(standby,"SELECT count(*) FROM pg_stat_wal_receiver WHERE status='streaming'",'1')
        wait_sql(primary,"SELECT count(*) FROM pg_stat_replication WHERE state='streaming'",'1')
        check_tenants(standby)
        report['replication']='PASS'
        log('PASS PHASE54_PRIMARY_STANDBY_STREAMING_REPLICATION')
        log('PASS PHASE54_REPLICATED_TENANTS_AND_FORCED_RLS')
        # Confirm an acknowledged write has crossed to standby before failing primary.
        sql(primary,"CREATE TABLE IF NOT EXISTS failover_markers(marker text PRIMARY KEY)")
        marker=secrets.token_hex(10)
        sql(primary,"INSERT INTO failover_markers VALUES ('"+marker+"')")
        wait_sql(standby,'SELECT marker FROM failover_markers',marker)
        observed_rpo(marker,sql(standby,'SELECT marker FROM failover_markers'))
        report['preverified_marker_replicated']=True
        report['rpo_note']='Only a preverified synthetic transaction was retained; asynchronous replication offers no zero-loss guarantee'
        log('PASS PHASE54_ACKNOWLEDGED_MARKER_ON_STANDBY_PRE_FENCE')
        # A network partition is not fencing: alive primary must never trigger promotion.
        primary_inspect=inspect_container(primary)
        witness=SimulatedQuorum(primary,standby,primary_inspect['Id'])
        try: witness.authorize(primary_inspect)
        except RuntimeError: log('PASS PHASE54_UNFENCED_PRIMARY_QUORUM_REFUSED')
        else: raise RuntimeError('witness approved live primary')
        docker('network','disconnect','--force',net,primary)
        try:
            partitioned=inspect_container(primary)
            if partitioned['State']['Running'] is not True:
                raise RuntimeError('primary stopped during partition simulation')
            try: witness.authorize(partitioned)
            except RuntimeError: log('PASS PHASE54_NETWORK_PARTITION_NO_PROMOTION')
            else: raise RuntimeError('witness approved split-brain promotion during partition')
            if sql(standby,'SELECT pg_is_in_recovery()')!='t':
                raise RuntimeError('standby became primary during network partition')
            report['partition']='PASS'
        finally:
            docker('network','connect','--alias','p54primary',net,primary)
        # Verify that replication recovers after the link is reattached.
        wait_sql(standby,"SELECT count(*) FROM pg_stat_wal_receiver WHERE status='streaming'",'1',timeout=120)
        log('PASS PHASE54_REPLICATION_RECOVERS_AFTER_PARTITION')
        # Quorum loss is fail-closed independently of primary fencing.
        try:
            witness.authorize(inspect_container(primary),available=('voter-a',))
        except RuntimeError:
            log('PASS PHASE54_QUORUM_LOSS_OR_LIVE_PRIMARY_REFUSES_PROMOTION')
        else:
            raise RuntimeError('unsafe authorization when majority absent')
        # Fail closed: no signed grant until the exact original primary is stopped.
        t0=time.monotonic()
        docker('kill','--signal=SIGKILL',primary)
        fenced=inspect_container(primary)
        require_fenced_primary(fenced,primary)
        log('PASS PHASE54_PRIMARY_FENCED_BEFORE_WITNESS_GRANT')
        try:
            witness.authorize(fenced, available=('voter-a',))
        except RuntimeError:
            log('PASS PHASE54_ONE_OF_THREE_CANNOT_AUTHORIZE')
        else:
            raise RuntimeError('single simulated voter approved failover')
        grant=witness.authorize(fenced,available=('voter-a','voter-b'))
        log('PASS PHASE54_TWO_OF_THREE_SIGNED_VOTES')
        report['quorum_epoch']=grant['body']['epoch']
        report['quorum']='SIGNED_2_OF_3_LOCAL_SIMULATION'
        log('PASS PHASE54_LOCAL_QUORUM_SIGNED_SINGLE_USE_GRANT')
        witness.verify_and_consume(grant,inspect_container(primary))
        log('PASS PHASE54_QUORUM_VERIFIED_BEFORE_PROMOTION')
        if sql(standby,'SELECT pg_promote(true,30)')!='t':raise RuntimeError('standby promotion unsuccessful')
        wait_sql(standby,'SELECT pg_is_in_recovery()','f',timeout=45)
        validate_promoted_state(sql(standby,'SELECT pg_is_in_recovery()'))
        require_fenced_primary(inspect_container(primary),primary)
        assert_no_second_primary(inspect_container(primary),sql(standby,'SELECT pg_is_in_recovery()'))
        if sql(standby,'SELECT marker FROM failover_markers')!=marker:
            raise RuntimeError('preverified acknowledged marker lost')
        sql(standby,"INSERT INTO failover_markers VALUES ('post-failover')")
        if sql(standby,"SELECT count(*) FROM failover_markers")!='2':
            raise RuntimeError('promoted server not writable')
        check_tenants(standby)
        seconds=round(time.monotonic()-t0,3)
        report['rto_seconds']=seconds
        report['rto_note']='Single-host manual failover duration from Docker SIGKILL to verified write; excludes client redirect and host recovery'
        if args.rto_budget_seconds is not None and seconds>args.rto_budget_seconds:
            raise RuntimeError('manual failover exceeded operator RTO drill budget')
        report['manual_failover']='PASS'
        log('PASS PHASE54_FENCED_MANUAL_PROMOTION_AND_WRITABLE_STANDBY')
        log('PASS PHASE54_POST_PROMOTION_RLS_AND_MARKER')
        log('PASS PHASE54_PRIMARY_REMAINS_FENCED')
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError) as exc:
        report['errors'].append(str(exc))
    finally:
        for kind,name in reversed(owned):
            cmd={'container':['docker','rm','-f',name],
                 'volume':['docker','volume','rm',name],
                 'network':['docker','network','rm',name]}[kind]
            try:
                p=subprocess.run(cmd,capture_output=True)
                if p.returncode:report['errors'].append('cleanup failed for '+kind+' '+name)
            except OSError as exc:report['errors'].append('Docker cleanup error: '+str(exc))
        if report['errors']:
            report['quorum']='BLOCKED'
            report['replication']='BLOCKED'
            report['manual_failover']='BLOCKED'
        REPORT.parent.mkdir(parents=True,exist_ok=True)
        REPORT.write_bytes((json.dumps(report,indent=2)+'\n').encode())
    log('PHASE54_REPLICATION: '+report['replication'])
    log('PHASE54_MANUAL_FAILOVER: '+report['manual_failover'])
    log('PHASE54_PARTITION: '+report['partition'])
    log('PHASE54_QUORUM: '+report['quorum'])
    log('PHASE54_HA: NOT_PROVEN')
    log('PRODUCTION: BLOCKED')
    log('REPORT: '+str(REPORT))
    if report['errors']:
        print('ERROR: '+report['errors'][0],file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':sys.exit(main())
