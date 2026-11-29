from __future__ import annotations

import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from prooflayer.foundation.billing_persistence import (
    LifecyclePersistenceError, PostgresSubscriptionCatalog,
    PostgresSubscriptionLifecycleStore,
)
from prooflayer.foundation.tenant import TenantContext

A, B = str(uuid4()), str(uuid4())
START = datetime(2026, 10, 1, tzinfo=timezone.utc)
PLAN = ('pilot', 'Pilot', 'Read only', 'active', 0, 'USD', 30, {'contracts': 5})
ROW = ('sub-1', A, 'active', START, START, START + timedelta(days=30), False) + PLAN

class Cursor:
    def __init__(self, f): self.f = f; self.rows = []
    def __enter__(self): return self
    def __exit__(self, *args): return None
    def execute(self, sql, params=None):
        self.f.history.append((sql, params, self.f.scope))
        if 'FROM billing_plans ORDER BY code' in sql:
            assert self.f.scope is None
            self.rows = [PLAN]
        elif 'FROM tenant_subscriptions AS s' in sql:
            assert self.f.scope is not None
            assert params == (self.f.scope,)
            self.rows = list(self.f.subscription_rows)
        else:
            raise AssertionError('unexpected sql ' + sql)
    def fetchall(self): return self.rows

class Factory:
    def __init__(self, rows=None):
        self.history=[]; self.scope=None
        self.subscription_rows = [ROW] if rows is None else rows
    @contextmanager
    def session(self, tenant=None):
        assert self.scope is None
        self.scope = tenant.tenant_id if tenant else None
        try: yield self
        finally: self.scope = None
    def cursor(self): return Cursor(self)

class CatalogTests(unittest.TestCase):
    def test_plans_read_globally_without_subscription_data(self):
        f=Factory(); plans=PostgresSubscriptionCatalog(f).list_plans()
        self.assertEqual(plans[0].code, 'pilot')
        self.assertIsNone(f.history[0][2])
    def test_current_subscription_transaction_scoped(self):
        f=Factory(); sub=PostgresSubscriptionCatalog(f).get_current_subscription(TenantContext(A))
        self.assertEqual(sub.tenant_id, A)
        self.assertEqual(f.history[0][2], A)
        self.assertEqual(f.history[0][1], (A,))
    def test_no_subscription_returns_none(self):
        self.assertIsNone(PostgresSubscriptionCatalog(Factory([])).get_current_subscription(TenantContext(A)))
    def test_invalid_tenant_is_rejected(self):
        with self.assertRaises(Exception):
            PostgresSubscriptionCatalog(Factory()).get_current_subscription(None)
    def test_cross_tenant_row_fails_closed(self):
        with self.assertRaises(LifecyclePersistenceError):
            PostgresSubscriptionCatalog(Factory()).get_current_subscription(TenantContext(B))
    def test_duplicate_current_subscription_fails_closed(self):
        with self.assertRaises(LifecyclePersistenceError):
            PostgresSubscriptionCatalog(Factory([ROW, ROW])).get_current_subscription(TenantContext(A))
    def test_lifecycle_writes_still_disabled(self):
        with self.assertRaises(RuntimeError): PostgresSubscriptionLifecycleStore()

if __name__ == '__main__': unittest.main()
