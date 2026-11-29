"""Read-only, deliberately gated checks of a disposable billing PostgreSQL fixture.

No migrations, seed data, login, writes, or introspection of user records.
Not a substitute for concurrent transaction integration tests.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, unquote
from uuid import UUID
from typing import Any
import os

ACK = 'I_ACKNOWLEDGE_DISPOSABLE'
REQUIRED = ('users', 'sessions', 'contracts', 'events', 'tenant_subscriptions', 'billing_lifecycle_events')


class StagingRefused(ValueError):
    pass


def verify_target(dsn: str, acknowledgement: str, tenant_a: str, tenant_b: str) -> tuple[str, str]:
    """Refuse non-loopback and non-disposable DBs BEFORE importing psycopg."""
    if acknowledgement != ACK:
        raise StagingRefused('explicit disposable acknowledgement required')
    try:
        uri = urlsplit(dsn)
        if uri.scheme not in ('postgresql', 'postgres') or not uri.hostname:
            raise ValueError('bad connection URL')
        if uri.hostname.lower() not in ('localhost', '127.0.0.1', '::1'):
            raise StagingRefused('only loopback PostgreSQL permitted')
        # Reject URI query parameters completely: libpq can interpret host/hostaddr,
        # service or other connection settings there, overriding the checked host.
        if uri.query or uri.fragment:
            raise StagingRefused('connection URL query and fragment are not permitted')
        if not uri.path.startswith('/') or uri.path.startswith('//'):
            raise StagingRefused('invalid database path')
        database = unquote(uri.path[1:])
        if not uri.username or uri.password is None:
            raise StagingRefused('explicit test role and password required')
        try:
            port = uri.port
        except ValueError as exc:
            raise StagingRefused('invalid PostgreSQL port') from exc
        if port is None or not (1 <= port <= 65535):
            raise StagingRefused('explicit PostgreSQL port required')
        if not database.startswith('prooflayer_disposable_') or '/' in database or not database.strip():
            raise StagingRefused('database name must begin prooflayer_disposable_')
        a, b = str(UUID(tenant_a)), str(UUID(tenant_b))
    except (ValueError, TypeError) as exc:
        if isinstance(exc, StagingRefused):
            raise
        raise StagingRefused('invalid PostgreSQL URL or tenant IDs') from exc
    if a == b:
        raise StagingRefused('two distinct tenant IDs required')
    return a, b


def audit_connection(conn: Any, a: str, b: str) -> dict:
    """Execute *only* read-only transactions; never emit row contents."""
    findings: list[str] = []
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION READ ONLY')
            cur.execute("SELECT current_database(), current_user, current_setting('server_version_num')::integer")
            database, role, version = cur.fetchone()
            if not str(database).startswith('prooflayer_disposable_'):
                raise StagingRefused('connected database does not match disposable naming guard')
            if int(version) < 160000:
                findings.append('PostgreSQL 16+ required')
            cur.execute('SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user')
            flags = cur.fetchone()
            if not flags or any(flags):
                raise StagingRefused('database role has elevated RLS-bypass privileges')
            cur.execute('''SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                           FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                           WHERE n.nspname=current_schema() AND c.relname = ANY(%s)''',
                        (list(REQUIRED),))
            tables = {name: bool(rls and force) for name, rls, force in cur.fetchall()}
            for name in REQUIRED:
                if name not in tables:
                    findings.append('missing table: ' + name)
                elif not tables[name]:
                    findings.append('RLS not forced: ' + name)
            # Never query tenant-owned tables when policies are absent.
            if findings:
                return {'role': role, 'server_version_num': int(version),
                        'rls_forced': tables, 'checks': {}, 'findings': findings, 'status': 'FAIL'}
            checks = {}
            for tenant, other, label in ((a, b, 'A'), (b, a, 'B')):
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                cur.execute('SELECT prooflayer_current_tenant_id()::text')
                resolved = cur.fetchone()[0]
                if resolved != tenant:
                    findings.append('transaction-local tenant mismatch: ' + label)
                for table in ('tenant_subscriptions', 'billing_lifecycle_events'):
                    # Count-only query: no protected user data exported.
                    cur.execute(f'SELECT count(*) FROM {table} WHERE tenant_id = %s', (other,))
                    foreign = int(cur.fetchone()[0])
                    checks[f'{label}_{table}_foreign_visible'] = foreign
                    if foreign:
                        findings.append(f'{table}: cross-tenant rows visible to {label}')
                    cur.execute(f'SELECT count(*) FROM {table} WHERE tenant_id = %s', (tenant,))
                    checks[f'{label}_{table}_own_count'] = int(cur.fetchone()[0])
            # A valid isolation test requires nonempty fixture rows on BOTH sides
            # for EACH tenant-owned billing table. A global/one-sided count can
            # otherwise hide an entirely empty (and untested) tenant policy.
            for label in ('A', 'B'):
                for table in ('tenant_subscriptions', 'billing_lifecycle_events'):
                    if not checks[f'{label}_{table}_own_count']:
                        findings.append(f'INCONCLUSIVE: no fixture rows for {label} in {table}')
            return {'role': role, 'server_version_num': int(version),
                    'rls_forced': tables, 'checks': checks, 'findings': findings,
                    'status': 'FAIL' if findings else 'PASS'}


def run(dsn: str, acknowledgement: str, a: str, b: str) -> dict:
    a, b = verify_target(dsn, acknowledgement, a, b)
    try:
        import psycopg
    except ImportError as exc:
        raise StagingRefused('psycopg is not installed; no database accessed') from exc
    with psycopg.connect(dsn, connect_timeout=5, options='-c statement_timeout=5000') as conn:
        # No CREATE/INSERT/UPDATE/DELETE or migration operation in this path.
        return audit_connection(conn, a, b)
