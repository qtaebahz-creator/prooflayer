"""Read-only PostgreSQL billing schema preflight. NEVER migrates or writes.

Run only against a disposable staging DB using a READ-ONLY role:
  DATABASE_URL='postgresql://readonly:...@localhost:5433/...' \
    python scripts/check-billing-staging-readonly.py
"""
from __future__ import annotations
import json, os, sys


TABLES = ('tenants', 'users', 'billing_plans', 'tenant_subscriptions', 'billing_lifecycle_events')


def main() -> int:
    dsn=os.getenv('DATABASE_URL','')
    if not dsn or os.getenv('PROOFLAYER_DISPOSABLE_STAGING') != 'I_ACKNOWLEDGE_DISPOSABLE':
        print('REFUSED: disposable staging acknowledgement and DATABASE_URL required',file=sys.stderr)
        return 2
    try:
        import psycopg
    except ImportError:
        print('psycopg unavailable; install in isolated test environment',file=sys.stderr)
        return 2
    try:
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            with conn.transaction():
                with conn.cursor() as c:
                    c.execute('SET TRANSACTION READ ONLY')
                    c.execute("SELECT current_user, current_setting('server_version_num')::int")
                    role,version=c.fetchone()
                    c.execute('SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user')
                    bypass,superuser=c.fetchone()
                    c.execute("""SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                                 WHERE n.nspname = current_schema() AND c.relname = ANY(%s)""",
                              (list(TABLES),))
                    records={row[0]: {'rls':row[1], 'force':row[2]} for row in c.fetchall()}
                    c.execute('SELECT migration_id FROM schema_migrations ORDER BY migration_id')
                    migrations=[row[0] for row in c.fetchall()]
                    findings=[]
                    if version < 160000: findings.append('PostgreSQL 16+ required')
                    if bypass or superuser: findings.append('role bypasses RLS')
                    for table in ('tenant_subscriptions','billing_lifecycle_events'):
                        if table not in records: findings.append('missing '+table)
                        elif not (records[table]['rls'] and records[table]['force']):
                            findings.append('RLS not forced: '+table)
                    print(json.dumps({'server_version_num':version,'role':role,
                          'tables':records,'migrations':migrations,'findings':findings},indent=2))
                    return 1 if findings else 0
    except Exception as e:
        print('Preflight unable to complete: '+type(e).__name__,file=sys.stderr)
        return 2

if __name__=='__main__': raise SystemExit(main())
