"""Independent, read-only RLS session-boundary checks on disposable fixtures.

Never creates a table, seeds data, changes application state or exports row content.
Not a substitute for full PostgreSQL concurrency/crash testing.
"""
from __future__ import annotations
from .staging_audit import verify_target, StagingRefused, ACK

TABLES = ('tenant_subscriptions', 'billing_lifecycle_events')


def audit_session_boundaries(conn, tenant_a: str, tenant_b: str) -> dict:
    """Verify transaction-local tenant context is cleared at each transaction boundary."""
    issues = []
    counts = {}
    # psycopg autocommit=True ensures each `conn.transaction()` is a top-level
    # transaction, not a savepoint inside an implicitly open transaction.
    for label, tenant, other in (('unset_before', None, None),
                                 ('A', tenant_a, tenant_b),
                                 ('unset_between', None, None),
                                 ('B', tenant_b, tenant_a),
                                 ('unset_after', None, None)):
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute('SET TRANSACTION READ ONLY')
                if tenant is not None:
                    cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                cur.execute('SELECT prooflayer_current_tenant_id()::text')
                actual = cur.fetchone()[0]
                if (str(actual) if actual is not None else None) != tenant:
                    issues.append(f'{label}: tenant context mismatch or leaked')
                    continue  # Avoid querying tables under an unexpected context.
                for table in TABLES:  # fixed allowlist, not user input
                    cur.execute(f'SELECT count(*) FROM {table}')
                    visible = int(cur.fetchone()[0])
                    counts[f'{label}_{table}_visible'] = visible
                    if tenant is None:
                        if visible != 0:
                            issues.append(f'{label}: rows visible without tenant context in {table}')
                    else:
                        cur.execute(f'SELECT count(*) FROM {table} WHERE tenant_id = %s', (tenant,))
                        own = int(cur.fetchone()[0])
                        cur.execute(f'SELECT count(*) FROM {table} WHERE tenant_id = %s', (other,))
                        foreign = int(cur.fetchone()[0])
                        counts[f'{label}_{table}_own'] = own
                        counts[f'{label}_{table}_foreign'] = foreign
                        if not own:
                            issues.append(f'{label}: empty fixture for {table}')
                        if foreign or visible != own:
                            issues.append(f'{label}: cross-tenant visibility in {table}')
    return {'status': 'FAIL' if issues else 'PASS', 'checks': counts, 'findings': issues}


def run(dsn: str, acknowledgement: str, tenant_a: str, tenant_b: str) -> dict:
    a, b = verify_target(dsn, acknowledgement, tenant_a, tenant_b)
    try:
        import psycopg
    except ImportError as exc:
        raise StagingRefused('psycopg missing; database not accessed') from exc
    # First run existing role/table/forced-RLS audit before any boundary checks.
    from .staging_audit import audit_connection
    with psycopg.connect(dsn, connect_timeout=5,
                         options='-c statement_timeout=5000', autocommit=True) as conn:
        base = audit_connection(conn, a, b)
        if base['status'] != 'PASS':
            return {'status': 'FAIL', 'stage': 'base_audit', 'findings': base['findings']}
        boundary = audit_session_boundaries(conn, a, b)
        return {'status': boundary['status'], 'stage': 'transaction_boundaries',
                'findings': boundary['findings'], 'checks': boundary['checks']}
