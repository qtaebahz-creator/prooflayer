#!/usr/bin/env python3
"""Run billing draft integration ONLY in a brand-new disposable local PostgreSQL fixture.

Requires --docker and a literal acknowledgment; never accepts user DSNs.
Does not activate billing HTTP endpoints or touch the Phase 15/16 databases.
"""
from __future__ import annotations
import argparse
import os
import secrets
import sys
import tempfile
import time
import unittest
from pathlib import Path
from uuid import uuid4

from run_phase16_shim import docker_cluster

ROOT = Path(__file__).resolve().parents[1]
DATABASE = 'prooflayer_disposable_phase17'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker', action='store_true', required=True)
    parser.add_argument('--ack-disposable-billing-draft', action='store_true', required=True)
    args = parser.parse_args()
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import make_conninfo
    from prooflayer.foundation.db import PostgresConfig, PostgresConnectionFactory
    from prooflayer.foundation.tenant import TenantContext
    from phase17_billing_cases import BillingPostgresTests

    for k in list(os.environ):
        if k.upper().startswith('PG'):
            del os.environ[k]
    password = secrets.token_urlsafe(32)
    with docker_cluster(password) as (port, client, backup):
        settings=dict(host='127.0.0.1',hostaddr='127.0.0.1',port=port,user='phase16_admin',
            password=password,dbname='postgres',connect_timeout=3,sslmode='disable',
            options='-c statement_timeout=10000')
        deadline=time.monotonic()+60
        while True:
            try:
                admin=psycopg.connect(**settings,autocommit=True)
                break
            except psycopg.OperationalError:
                if time.monotonic()>=deadline:
                    raise RuntimeError('Disposable PostgreSQL fixture did not start') from None
                time.sleep(.5)
        with admin:
            if not 160000 <= admin.info.server_version < 170000:
                raise RuntimeError('PostgreSQL 16 required')
            print(f'Disposable PostgreSQL server_version_num={admin.info.server_version}',flush=True)
            admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(DATABASE)))
        settings['dbname']=DATABASE
        app_pass=secrets.token_urlsafe(32)
        app=dict(settings,user='phase17_app',password=app_pass)
        tenants=[TenantContext(str(uuid4())),TenantContext(str(uuid4()))]
        with psycopg.connect(**settings) as conn:
            conn.execute((ROOT/'migrations/0001_foundation.sql').read_text('utf-8'))
            # Deliberately apply the RECONSTRUCTED DRAFT only to this isolated temporary DB.
            conn.execute((ROOT/'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql').read_text('utf-8'))
            conn.execute(sql.SQL('CREATE ROLE phase17_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}').format(sql.Literal(app_pass)))
            conn.execute('''REVOKE ALL ON SCHEMA public FROM PUBLIC;
                GRANT USAGE ON SCHEMA public TO phase17_app;
                GRANT SELECT ON billing_plans TO phase17_app;
                GRANT SELECT, INSERT ON billing_lifecycle_events TO phase17_app;
                GRANT SELECT, INSERT ON tenant_subscriptions TO phase17_app;
                GRANT UPDATE (status, current_period_start, current_period_end,
                              cancel_at_period_end, version, updated_at)
                     ON tenant_subscriptions TO phase17_app;''')
            for i,tenant in enumerate(tenants):
                conn.execute('INSERT INTO tenants (id,slug,display_name) VALUES (%s,%s,%s)',
                    (tenant.tenant_id,f'phase17-{i}',f'Disposable {i}'))
            conn.execute("""INSERT INTO billing_plans (code,display_name,status,monthly_price_minor,currency,trial_days)
                          VALUES ('basic','Basic','active',0,'MYR',0)""")
        factory=PostgresConnectionFactory(PostgresConfig(make_conninfo(**app)))
        BillingPostgresTests.fixture=dict(admin=settings,app=app,tenants=tenants,factory=factory)
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(BillingPostgresTests)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,RuntimeError,Exception) as e:
        # Deliberately avoid leaking secret-bearing command/connection strings.
        print(f'Phase 17 isolated fixture failed: {type(e).__name__}',file=sys.stderr)
        raise SystemExit(2)
