"""Phase 17 real PostgreSQL billing tests; only the disposable launcher sets fixture."""
from __future__ import annotations

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from psycopg import connect, sql
from psycopg.conninfo import make_conninfo

from prooflayer.foundation.billing_persistence import IdempotencyConflict, LifecyclePersistenceError, PostgresSubscriptionCatalog
from prooflayer.foundation.db import PostgresConfig, PostgresConnectionFactory
from prooflayer.foundation.lifecycle_transaction import StagingPostgresLifecycleStore
from prooflayer.foundation.tenant import TenantContext

UTC = timezone.utc


class BillingPostgresTests(unittest.TestCase):
    """Independent tests use a freshly seeded disposable database for each case."""

    @classmethod
    def setUpClass(cls):
        if not hasattr(cls, 'fixture'):
            raise RuntimeError('Use run-phase17-postgres.py; never connect to an existing DB')

    def setUp(self):
        f = self.fixture
        self.a, self.b = f['tenants']
        self.factory = f['factory']
        self.store = StagingPostgresLifecycleStore(self.factory, disposable_staging_acknowledged=True)
        self.catalog = PostgresSubscriptionCatalog(self.factory)
        self.start = datetime(2026, 11, 1, tzinfo=UTC)
        self.end = self.start + timedelta(days=30)
        # Isolated subscription per test, tenant-specific, to avoid test ordering coupling.
        self.ids = []
        for tenant in (self.a, self.b):
            key = 'sub-' + uuid4().hex
            with connect(**f['admin']) as conn:
                conn.execute('''INSERT INTO tenant_subscriptions
                    (subscription_id, tenant_id, plan_code, status, starts_at, current_period_start, current_period_end)
                    VALUES (%s,%s,'basic','active',%s,%s,%s)''',
                    (key, tenant.tenant_id, self.start, self.start, self.end))
            self.ids.append(key)

    def tearDown(self):
        # Clean only our own test rows, as the superuser on disposable fixture.
        with connect(**self.fixture['admin']) as conn:
            conn.execute('DELETE FROM billing_lifecycle_events WHERE subscription_id = ANY(%s)', (self.ids,))
            conn.execute('DELETE FROM tenant_subscriptions WHERE subscription_id = ANY(%s)', (self.ids,))

    def test_rls_billing_tables_and_non_bypass_role(self):
        with self.factory.session() as conn:
            rows = conn.execute("""SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class
                WHERE relnamespace = 'public'::regnamespace AND relname IN
                ('tenant_subscriptions','billing_lifecycle_events')""").fetchall()
            self.assertEqual({x[0]:(x[1],x[2]) for x in rows},
                             {'tenant_subscriptions':(True,True),'billing_lifecycle_events':(True,True)})
            self.assertEqual(conn.execute('SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone(),
                             (False,False))
        with self.factory.session(self.a) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM tenant_subscriptions').fetchone()[0],1)
        with self.factory.session(self.b) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM tenant_subscriptions').fetchone()[0],1)
        with self.factory.session() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM tenant_subscriptions').fetchone()[0],0)

    def test_cancel_replay_and_conflicting_key(self):
        key = uuid4().hex
        one = self.store.cancel(self.a,self.ids[0],at_period_end=False,idempotency_key=key)
        self.assertEqual(one.subscription.status,'canceled')
        again = self.store.cancel(self.a,self.ids[0],at_period_end=False,idempotency_key=key)
        self.assertTrue(again.replayed)
        self.assertEqual(again.event_id, one.event_id)
        with self.assertRaises(IdempotencyConflict):
            self.store.cancel(self.a,self.ids[0],at_period_end=True,idempotency_key=key)
        with self.factory.session(self.a) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM billing_lifecycle_events').fetchone()[0],1)

    def test_renew_then_replay(self):
        key=uuid4().hex
        result=self.store.renew(self.a,self.ids[0],period_start=self.end,
            period_end=self.end+timedelta(days=30),idempotency_key=key)
        self.assertEqual(result.subscription.status,'active')
        replay=self.store.renew(self.a,self.ids[0],period_start=self.end,
            period_end=self.end+timedelta(days=30),idempotency_key=key)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.event_id,result.event_id)

    def test_cross_tenant_access_denied(self):
        with self.assertRaises(LookupError):
            self.store.cancel(self.a,self.ids[1],at_period_end=False,idempotency_key=uuid4().hex)
        with self.factory.session(self.a) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM tenant_subscriptions WHERE subscription_id=%s',(self.ids[1],)).fetchone()[0],0)

    def test_concurrent_same_key_only_one_event(self):
        key = uuid4().hex
        barrier = threading.Barrier(2)
        def do_cancel():
            barrier.wait(timeout=10)
            return self.store.cancel(self.a,self.ids[0],at_period_end=False,idempotency_key=key)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(do_cancel) for _ in range(2)]
            outputs=[f.result(timeout=20) for f in futures]
        self.assertEqual(outputs[0].event_id,outputs[1].event_id)
        self.assertEqual(sorted([x.replayed for x in outputs]),[False,True])
        with self.factory.session(self.a) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM billing_lifecycle_events').fetchone()[0],1)

    def test_rollback_when_event_insert_denied(self):
        # Deliberately force the event insert to fail with an invalid actor FK.
        with self.assertRaises(Exception):
            self.store.cancel(self.a,self.ids[0],at_period_end=False,
                idempotency_key=uuid4().hex,actor_user_id=str(uuid4()))
        with self.factory.session(self.a) as conn:
            self.assertEqual(conn.execute('SELECT status FROM tenant_subscriptions WHERE subscription_id=%s',
                                          (self.ids[0],)).fetchone()[0],'active')
            self.assertEqual(conn.execute('SELECT count(*) FROM billing_lifecycle_events').fetchone()[0],0)

    def test_no_tenant_context_sees_no_events(self):
        self.store.cancel(self.a,self.ids[0],at_period_end=False,idempotency_key=uuid4().hex)
        with self.factory.session() as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM billing_lifecycle_events').fetchone()[0],0)

    def test_mismatched_tenant_write_rejected_by_rls(self):
        with self.factory.session(self.a) as conn:
            with self.assertRaises(Exception) as caught:
                conn.execute('''INSERT INTO tenant_subscriptions
                    (subscription_id, tenant_id, plan_code, status, starts_at, current_period_start, current_period_end)
                    VALUES (%s,%s,'basic','active',%s,%s,%s)''',
                    ('evil-'+uuid4().hex,self.b.tenant_id,self.start,self.start,self.end))
            self.assertIn('row-level security', str(caught.exception).lower())
