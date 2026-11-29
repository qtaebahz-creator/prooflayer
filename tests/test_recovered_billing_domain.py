from datetime import datetime, timedelta, timezone
import unittest

from prooflayer.foundation.billing import BillingPlan, TenantSubscription, InMemorySubscriptionCatalog
from prooflayer.foundation.tenant import TenantContext

A = '11111111-1111-4111-8111-111111111111'
B = '22222222-2222-4222-8222-222222222222'

class BillingDomainRecoveredTests(unittest.TestCase):
    def setUp(self):
        self.plan = BillingPlan('pilot', 'Pilot', 'Controlled evaluation', 'active', 0, 'usd', 30, {})
        start = datetime(2026, 10, 1, tzinfo=timezone.utc)
        self.subscription = TenantSubscription('sub1', A, self.plan, 'trialing', start, start, start+timedelta(days=30), False)

    def test_allowlisted_serialization(self):
        doc = self.subscription.as_json(now=datetime(2026, 10, 2, tzinfo=timezone.utc))
        self.assertEqual(doc['tenantId'], A)
        self.assertEqual(doc['plan']['code'], 'pilot')
        self.assertNotIn('password', str(doc))

    def test_tenant_isolation(self):
        catalog = InMemorySubscriptionCatalog([self.plan], [self.subscription])
        self.assertIsNone(catalog.get_current_subscription(TenantContext(B)))
        self.assertEqual('sub1', catalog.get_current_subscription(TenantContext(A)).subscription_id)
        with self.assertRaises(Exception):
            catalog.get_current_subscription(None)

    def test_reject_invalid_dates(self):
        with self.assertRaises(ValueError):
            TenantSubscription('sub1', A, self.plan, 'active', datetime.now(), datetime.now(), datetime.now(), False)
        with self.assertRaises(ValueError):
            TenantSubscription('sub1', A, self.plan, 'active', self.subscription.starts_at, self.subscription.current_period_end, self.subscription.current_period_start, False)

    def test_prevent_duplicate_tenant_subscription(self):
        with self.assertRaises(ValueError):
            InMemorySubscriptionCatalog([self.plan], [self.subscription, self.subscription])

    def test_price_validation(self):
        with self.assertRaises(ValueError):
            BillingPlan('pilot', 'Pilot', '', 'active', -1, 'USD', 30, {})

if __name__ == '__main__':
    unittest.main()
