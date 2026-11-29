import unittest
from datetime import datetime, timezone, timedelta
from dataclasses import replace
from uuid import uuid4
from prooflayer.foundation.billing import BillingPlan, TenantSubscription
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation.lifecycle_preview import (
    TransitionRejected, preview_transition, request_digest
)


class LifecyclePreviewTests(unittest.TestCase):
    def setUp(self):
        self.tenant = TenantContext(str(uuid4()))
        self.other = TenantContext(str(uuid4()))
        self.now = datetime(2026, 11, 9, tzinfo=timezone.utc)
        p = BillingPlan('basic','Basic','','active',0,'MYR',0,{})
        self.sub = TenantSubscription('s1', self.tenant.tenant_id,p,'active',
            self.now-timedelta(days=30), self.now-timedelta(days=1),
            self.now+timedelta(days=29),False)

    def test_cross_tenant_rejected(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(self.sub,self.other,'cancel',now=self.now)

    def test_cancel_immediate(self):
        result = preview_transition(self.sub,self.tenant,'cancel',now=self.now)
        self.assertEqual(result.resulting_subscription.status,'canceled')
        self.assertEqual(self.sub.status,'active')

    def test_cancel_at_period_end(self):
        result = preview_transition(self.sub,self.tenant,'cancel',at_period_end=True,now=self.now)
        self.assertEqual(result.resulting_subscription.status,'active')
        self.assertTrue(result.resulting_subscription.cancel_at_period_end)

    def test_cancel_boolean_required(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(self.sub,self.tenant,'cancel',at_period_end='false',now=self.now)

    def test_expiry_not_early(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(self.sub,self.tenant,'expire',now=self.now)
        result=preview_transition(self.sub,self.tenant,'expire',now=self.sub.current_period_end)
        self.assertEqual(result.resulting_subscription.status,'expired')

    def test_past_due_only_eligible(self):
        self.assertEqual(preview_transition(self.sub,self.tenant,'past_due',now=self.now).resulting_subscription.status,'past_due')
        with self.assertRaises(TransitionRejected):
            preview_transition(replace(self.sub,status='expired'),self.tenant,'past_due',now=self.now)

    def test_renew_requires_monotonic_period(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(self.sub,self.tenant,'renew',now=self.now,period_start=self.now,period_end=self.now+timedelta(days=30))
        start=self.sub.current_period_end
        result=preview_transition(self.sub,self.tenant,'renew',now=self.now,period_start=start,period_end=start+timedelta(days=30))
        self.assertEqual(result.resulting_subscription.current_period_start,start)

    def test_pending_cancel_blocks_renew(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(replace(self.sub,cancel_at_period_end=True),self.tenant,'renew',now=self.now,period_start=self.sub.current_period_end,period_end=self.sub.current_period_end+timedelta(days=30))

    def test_digest_stable_and_tenant_scoped(self):
        args={'period_start':self.now, 'period_end':self.now+timedelta(days=30)}
        a=request_digest(self.tenant,'s1','renew',args)
        self.assertEqual(a,request_digest(self.tenant,'s1','renew',dict(reversed(list(args.items())))))
        self.assertNotEqual(a,request_digest(self.other,'s1','renew',args))
        self.assertNotEqual(a,request_digest(self.tenant,'s1','cancel',args))

    def test_naive_timestamps_rejected(self):
        with self.assertRaises(ValueError):
            preview_transition(self.sub,self.tenant,'expire',now=datetime(2026,11,9))

    def test_unknown_action_rejected(self):
        with self.assertRaises(TransitionRejected):
            preview_transition(self.sub,self.tenant,'upgrade',now=self.now)

    def test_repeated_request_digest_not_execution(self):
        a=preview_transition(self.sub,self.tenant,'cancel',now=self.now)
        b=preview_transition(self.sub,self.tenant,'cancel',now=self.now+timedelta(seconds=1))
        self.assertEqual(a.request_digest,b.request_digest)
        self.assertEqual(self.sub.status,'active')

if __name__=='__main__': unittest.main()
