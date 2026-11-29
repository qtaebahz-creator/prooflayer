#!/usr/bin/env python3
"""Actual ProofLayer contract/event repositories in isolated Phase58 Patroni lab.
Only audited migration 0001 applied to a freshly generated disposable database.
"""
import json, os, sys, uuid, hashlib
from pathlib import Path
import psycopg
from psycopg import sql
sys.path.insert(0,'/opt/phase58/src')
from prooflayer.foundation.db import PostgresConfig,PostgresConnectionFactory
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation.repositories import ContractRepository,EventRepository
TENANTS={'A':str(uuid.UUID('10000000-0000-4000-8000-000000000058')),
         'B':str(uuid.UUID('20000000-0000-4000-8000-000000000058'))}

def admin():
    return psycopg.connect(host='proxy',port=15432,dbname='postgres',user='postgres',password=os.environ['PGPASSWORD'],connect_timeout=8)

def factory():
    return PostgresConnectionFactory(PostgresConfig('host=proxy port=15432 dbname=postgres user=phase58_app password='+os.environ['PHASE58_APP_PASSWORD']+' connect_timeout=8'))

def require(condition,message):
    if not condition:raise RuntimeError(message)

def init():
    with admin() as con:
        con.execute(Path('/opt/phase58/migrations/0001_foundation.sql').read_text())
        for k,uid in TENANTS.items():
            con.execute('INSERT INTO tenants(id,slug,display_name) VALUES (%s,%s,%s)',(uid,'p58-'+k,'Lab '+k))
        # App identity is a real LOGIN role without bypassrls or superuser rights.
        con.execute(sql.SQL('CREATE ROLE phase58_app LOGIN PASSWORD {} NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE').format(sql.Literal(os.environ['PHASE58_APP_PASSWORD'])))
        con.execute('GRANT USAGE ON SCHEMA public TO phase58_app')
        con.execute('GRANT SELECT ON tenants TO phase58_app')
        con.execute('GRANT SELECT, INSERT, UPDATE ON contracts, events, jobs TO phase58_app')
    print('PASS PHASE58_REVIEWED_MIGRATION_AND_LIMITED_APP_ROLE')

def check_rls():
    with admin() as con:
        rows=con.execute("SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE relname IN ('contracts','events','jobs') ORDER BY relname").fetchall()
        require(len(rows)==3 and all(r[1] and r[2] for r in rows),'foundation FORCE RLS missing')
    f=factory()
    with f.connect() as unscoped:
        require(unscoped.execute('SELECT count(*) FROM contracts').fetchone()[0]==0,
                'unscoped app role can read tenant contracts')
    for k,uid in TENANTS.items():
        with f.session(TenantContext(uid)) as con:
            visible=con.execute('SELECT id FROM tenants ORDER BY id').fetchall()
            # tenants is global metadata, repo accesses tenant scoped contracts.
            cross='B' if k=='A' else 'A'
            require(ContractRepository(con,TenantContext(uid)).get_snapshot('contract-'+cross) is None,'cross-tenant repository leak')
    print('PASS PHASE58_FORCED_RLS_AND_REPOSITORY_TENANT_FILTERS')

def before():
    f=factory()
    for k,uid in TENANTS.items():
        with f.session(TenantContext(uid)) as con:
            rep=ContractRepository(con,TenantContext(uid))
            rep.save_snapshot('contract-'+k,{'status':'active','description':'phase58 '+k})
            ev=EventRepository(con,TenantContext(uid)).append('contract-'+k,'created',{'tenant':k})
            require(ev['sequence']==1,'unexpected initial sequence')
            con.execute('INSERT INTO jobs(job_id,tenant_id,job_type,payload_json,idempotency_key) VALUES (%s,%s,%s,%s::jsonb,%s)',(str(uuid.uuid4()),uid,'audit',json.dumps({'tenant':k}),'phase58-once'))
    check_rls()
    print('PASS PHASE58_REAL_REPOSITORY_SEEDED_PRE_FAILOVER')

def after():
    f=factory()
    for k,uid in TENANTS.items():
        with f.session(TenantContext(uid)) as con:
            rep=ContractRepository(con,TenantContext(uid))
            snap=rep.get_snapshot('contract-'+k)
            require(snap and snap.get('description')=='phase58 '+k,'committed contract lost after promotion')
            evs=EventRepository(con,TenantContext(uid)).events_for('contract-'+k)
            require(len(evs)==1 and evs[0]['type']=='created','committed event lost/duplicated')
            require(rep.get_snapshot('contract-'+('B' if k=='A' else 'A')) is None,'cross tenant contract leaked')
            require(con.execute('SELECT count(*) FROM jobs WHERE idempotency_key=%s',('phase58-once',)).fetchone()[0]==1,'pre-existing idempotency key missing')
            EventRepository(con,TenantContext(uid)).append('contract-'+k,'recovered',{'tenant':k})
            con.execute('INSERT INTO jobs(job_id,tenant_id,job_type,payload_json,idempotency_key) VALUES (%s,%s,%s,%s::jsonb,%s) ON CONFLICT (tenant_id,idempotency_key) DO NOTHING',(str(uuid.uuid4()),uid,'audit',json.dumps({'retry':True}),'phase58-once'))
            require(con.execute('SELECT count(*) FROM jobs WHERE idempotency_key=%s',('phase58-once',)).fetchone()[0]==1,'idempotency replay duplicated')
    check_rls()
    print('PASS PHASE58_REPOSITORIES_RECONNECT_AND_IDEMPOTENT_REPLAY')

def rejoin():
    f=factory()
    for k,uid in TENANTS.items():
        with f.session(TenantContext(uid)) as con:
            events=EventRepository(con,TenantContext(uid)).events_for('contract-'+k)
            require([e['type'] for e in events]==['created','recovered'],'event order not preserved after rejoin')
            require(events[1]['previousHash']==events[0]['hash'],'hash chain broken')
            require(con.execute('SELECT count(*) FROM jobs WHERE idempotency_key=%s',('phase58-once',)).fetchone()[0]==1,'duplicate job after rejoin')
    check_rls()
    print('PASS PHASE58_EVENT_HASH_CHAIN_AND_POST_REJOIN_INTEGRITY')

if __name__=='__main__':
    {'init':init,'before':before,'after':after,'rejoin':rejoin}[sys.argv[1]]()
