import json
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from uuid import uuid4
from prooflayer.foundation.billing import BillingPlan, TenantSubscription, SubscriptionNotFound
from prooflayer.foundation.billing_persistence import IdempotencyConflict, LifecyclePersistenceError
from prooflayer.foundation.lifecycle_transaction import StagingPostgresLifecycleStore
from prooflayer.foundation.tenant import TenantContext

class FakeDB:
    def __init__(self, row):
        self.row = row
        self.events = {}
        self.changes = []
        self.last_tenant = None
        self.fail_insert = False
    @contextmanager
    def session(self, tenant):
        self.last_tenant = tenant.tenant_id
        # Roll back in-memory fake if an exception is raised.
        old_row, old_events = self.row, dict(self.events)
        try:
            yield FakeConnection(self)
        except Exception:
            self.row, self.events = old_row, old_events
            raise

class FakeConnection:
    def __init__(self, db): self.db = db
    @contextmanager
    def cursor(self): yield FakeCursor(self.db)

class FakeCursor:
    def __init__(self, db): self.db = db; self.result = None; self.rowcount = 0
    def execute(self, sql, params):
        self.db.changes.append((sql.strip().split()[0], tuple(params)))
        if 'pg_advisory_xact_lock' in sql:
            self.result = None
        elif 'FROM billing_lifecycle_events' in sql:
            self.result = self.db.events.get((params[0], params[1]))
        elif 'FOR UPDATE OF s' in sql:
            self.result = self.db.row if self.db.row and str(self.db.row[1]) == params[0] and self.db.row[0] == params[1] else None
        elif 'UPDATE tenant_subscriptions' in sql:
            self.rowcount = 1
            r = list(self.db.row)
            r[2], r[4], r[5], r[6] = params[:4]
            self.db.row = tuple(r)
        elif 'INSERT INTO billing_lifecycle_events' in sql:
            if self.db.fail_insert: raise RuntimeError('simulated insert failure')
            self.db.events[(params[1],params[3])] = (params[0], params[5], params[4], params[7])
            self.rowcount = 1
        else: raise AssertionError('Unexpected query: ' + sql)
    def fetchone(self): return self.result

class Phase7Tests(unittest.TestCase):
    def setUp(self):
        self.tenant = TenantContext(str(uuid4()))
        self.other = TenantContext(str(uuid4()))
        self.now = datetime(2026,11,9,tzinfo=timezone.utc)
        self.end = self.now + timedelta(days=30)
        self.row = ('sub-1', self.tenant.tenant_id,'active', self.now-timedelta(days=30),
                    self.now,self.end,False,'basic','Basic','','active',0,'MYR',0,{})
        self.db = FakeDB(self.row)
        self.store = StagingPostgresLifecycleStore(self.db, disposable_staging_acknowledged=True)

    def test_requires_staging_acknowledgement(self):
        with self.assertRaises(RuntimeError): StagingPostgresLifecycleStore(self.db)
    def test_cancel_and_replay_exactly_once(self):
        first = self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k1')
        replay = self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k1')
        self.assertEqual(first.event_id,replay.event_id)
        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(len(self.db.events),1)
        self.assertEqual(replay.subscription.status,'canceled')
    def test_same_key_different_request_conflict(self):
        self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k1')
        with self.assertRaises(IdempotencyConflict):
            self.store.cancel(self.tenant,'sub-1',at_period_end=True,idempotency_key='k1')
    def test_cross_tenant_isolation(self):
        with self.assertRaises(SubscriptionNotFound):
            self.store.cancel(self.other,'sub-1',at_period_end=False,idempotency_key='x')
        self.assertFalse(self.db.events)
        self.assertEqual(self.db.row,self.row)
    def test_atomic_rollback_if_insert_fails(self):
        self.db.fail_insert = True
        with self.assertRaises(RuntimeError):
            self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='failed')
        self.assertEqual(self.db.row,self.row)
        self.assertFalse(self.db.events)
    def test_renewal_then_duplicate_replay(self):
        result=self.store.renew(self.tenant,'sub-1',period_start=self.end,
              period_end=self.end+timedelta(days=30),idempotency_key='renew')
        again=self.store.renew(self.tenant,'sub-1',period_start=self.end,
              period_end=self.end+timedelta(days=30),idempotency_key='renew')
        self.assertTrue(again.replayed)
        self.assertEqual(result.subscription.current_period_end,again.subscription.current_period_end)
    def test_duplicate_key_is_tenant_scoped(self):
        self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k')
        with self.assertRaises(SubscriptionNotFound):
            self.store.cancel(self.other,'sub-1',at_period_end=False,idempotency_key='k')
    def test_terminal_retransition_rejected(self):
        self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='one')
        with self.assertRaises(LifecyclePersistenceError):
            self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='two')
    def test_bad_key_prevents_db_session(self):
        with self.assertRaises(ValueError):
            self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key=' ')
        self.assertIsNone(self.db.last_tenant)
    def test_advisory_lock_before_row_lock(self):
        self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='sequence')
        sqls=[x[0] for x in self.db.changes]
        self.assertEqual(sqls[:5],['SELECT','SELECT','SELECT','UPDATE','INSERT'])
    def test_replay_snapshot_tamper_rejected(self):
        self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k')
        existing=list(self.db.events[(self.tenant.tenant_id,'k')]); payload=json.loads(existing[3]);payload['subscription']['tenantId']=self.other.tenant_id; existing[3]=json.dumps(payload)
        self.db.events[(self.tenant.tenant_id,'k')]=tuple(existing)
        with self.assertRaises(LifecyclePersistenceError):
            self.store.cancel(self.tenant,'sub-1',at_period_end=False,idempotency_key='k')

if __name__=='__main__': unittest.main()
