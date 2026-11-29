from __future__ import annotations

import json
import unittest
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.billing import (
    BillingPlan,
    InMemorySubscriptionCatalog,
    TenantSubscription,
)
from prooflayer.foundation.billing_http import BillingHTTPAPI
from prooflayer.foundation.tenant import TenantContext


TENANT_A = TenantContext("11111111-1111-4111-8111-111111111111")


class TenantDirectory:
    def resolve_active_tenant(self, slug: str) -> TenantContext | None:
        return TENANT_A if slug == "tenant-a" else None


@dataclass(frozen=True, slots=True)
class FakeLifecycleResult:
    subscription: TenantSubscription
    event_id: str = "event-1"
    event_type: str = "subscription.canceled"
    changed: bool = True
    replayed: bool = False


class FakeLifecycleStore:
    def __init__(self, subscription: TenantSubscription) -> None:
        self.subscription = subscription
        self.calls: list[tuple[str, dict[str, object]]] = []

    def cancel(self, tenant: TenantContext, subscription_id: str, **kwargs: object) -> FakeLifecycleResult:
        self.calls.append(
            (
                "cancel",
                {
                    "tenant_id": tenant.tenant_id,
                    "subscription_id": subscription_id,
                    **kwargs,
                },
            )
        )
        return FakeLifecycleResult(self.subscription)

    def renew(self, tenant: TenantContext, subscription_id: str, **kwargs: object) -> FakeLifecycleResult:
        self.calls.append(
            (
                "renew",
                {
                    "tenant_id": tenant.tenant_id,
                    "subscription_id": subscription_id,
                    **kwargs,
                },
            )
        )
        return FakeLifecycleResult(
            self.subscription, event_type="subscription.renewed"
        )

    def mark_past_due(self, tenant: TenantContext, subscription_id: str, **kwargs: object) -> FakeLifecycleResult:
        self.calls.append(
            (
                "past_due",
                {
                    "tenant_id": tenant.tenant_id,
                    "subscription_id": subscription_id,
                    **kwargs,
                },
            )
        )
        return FakeLifecycleResult(
            self.subscription, event_type="subscription.past_due"
        )

    def expire_if_due(self, tenant: TenantContext, subscription_id: str, **kwargs: object) -> FakeLifecycleResult:
        self.calls.append(
            (
                "expire",
                {
                    "tenant_id": tenant.tenant_id,
                    "subscription_id": subscription_id,
                    **kwargs,
                },
            )
        )
        return FakeLifecycleResult(
            self.subscription, event_type="subscription.expired"
        )


class BillingHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        store = InMemoryAuthStore()
        service = AuthService(store)
        self.auth = AuthHTTPAPI(service, TenantDirectory(), cookie_secure=False)
        self.principal = service.bootstrap_first_owner(
            TENANT_A, "owner@example.test", "owner-password-long-enough"
        )
        session = service.authenticate(
            TENANT_A, self.principal.email, "owner-password-long-enough"
        )
        self.cookie = {
            "Cookie": f"prooflayer_session={TENANT_A.tenant_id}.{session.token}"
        }
        pilot = BillingPlan(
            code="pilot",
            display_name="Pilot",
            description="Controlled evaluation",
            status="active",
            monthly_price_minor=0,
            currency="USD",
            trial_days=30,
            limits={},
        )
        self.subscription = TenantSubscription(
            subscription_id="subscription-1",
            tenant_id=TENANT_A.tenant_id,
            plan=pilot,
            status="trialing",
            starts_at=datetime.now(timezone.utc),
            current_period_start=datetime.now(timezone.utc),
            current_period_end=datetime.now(timezone.utc) + timedelta(days=30),
            cancel_at_period_end=False,
        )
        self.lifecycle_store = FakeLifecycleStore(self.subscription)
        self.billing = BillingHTTPAPI(
            self.auth,
            InMemorySubscriptionCatalog([pilot], [self.subscription]),
            self.lifecycle_store,
        )

    def test_requires_authentication_and_returns_allowlisted_plan(self) -> None:
        response = self.billing.dispatch("GET", "/v1/billing/plans", {})
        self.assertEqual(401, response.status)

        response = self.billing.dispatch("GET", "/v1/billing/plans", self.cookie)
        self.assertEqual(200, response.status)
        payload = json.loads(response.body)
        self.assertEqual("pilot", payload["plans"][0]["code"])
        self.assertNotIn("password", payload["plans"][0])

    def test_returns_current_tenant_subscription(self) -> None:
        response = self.billing.dispatch(
            "GET", "/v1/billing/subscription", self.cookie
        )
        self.assertEqual(200, response.status)
        payload = json.loads(response.body)
        self.assertEqual("trialing", payload["subscription"]["status"])
        self.assertEqual(TENANT_A.tenant_id, payload["subscription"]["tenantId"])

    def test_cancel_requires_owner_or_admin(self) -> None:
        store = InMemoryAuthStore()
        service = AuthService(store)
        auth = AuthHTTPAPI(service, TenantDirectory(), cookie_secure=False)
        member = service.register_local_user(
            TENANT_A, "member@example.test", "member-password-long-enough", role="member"
        )
        session = service.authenticate(
            TENANT_A, member.email, "member-password-long-enough"
        )
        billing = BillingHTTPAPI(
            auth,
            InMemorySubscriptionCatalog([self.subscription.plan], [self.subscription]),
            self.lifecycle_store,
        )
        response = billing.dispatch(
            "POST",
            "/v1/billing/subscription/cancel",
            {
                "Cookie": f"prooflayer_session={TENANT_A.tenant_id}.{session.token}",
                "Content-Type": "application/json",
                "Idempotency-Key": "deny-member-cancel",
            },
            b'{"subscriptionId":"subscription-1","atPeriodEnd":true}',
        )
        self.assertEqual(403, response.status)

    def test_cancel_command_requires_idempotency_key_and_records_actor(self) -> None:
        response = self.billing.dispatch(
            "POST",
            "/v1/billing/subscription/cancel",
            {
                **self.cookie,
                "Content-Type": "application/json",
                "Idempotency-Key": "cancel-subscription-1",
            },
            b'{"subscriptionId":"subscription-1","atPeriodEnd":true}',
        )
        self.assertEqual(200, response.status)
        payload = json.loads(response.body)
        self.assertEqual("subscription.canceled", payload["event"]["type"])
        operation, details = self.lifecycle_store.calls[-1]
        self.assertEqual("cancel", operation)
        self.assertTrue(details["at_period_end"])
        self.assertEqual("cancel-subscription-1", details["idempotency_key"])
        self.assertEqual(self.principal.user_id, details["actor_user_id"])

        missing_key = self.billing.dispatch(
            "POST",
            "/v1/billing/subscription/cancel",
            {**self.cookie, "Content-Type": "application/json"},
            b'{"subscriptionId":"subscription-1","atPeriodEnd":true}',
        )
        self.assertEqual(400, missing_key.status)

    def test_renew_command_parses_period(self) -> None:
        response = self.billing.dispatch(
            "POST",
            "/v1/billing/subscription/renew",
            {
                **self.cookie,
                "Content-Type": "application/json",
                "Idempotency-Key": "renew-subscription-1",
            },
            json.dumps(
                {
                    "subscriptionId": "subscription-1",
                    "periodStart": "2026-10-11T00:00:00Z",
                    "periodEnd": "2026-11-10T00:00:00Z",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(200, response.status)
        operation, details = self.lifecycle_store.calls[-1]
        self.assertEqual("renew", operation)
        self.assertEqual(timezone.utc, details["period_start"].tzinfo)


if __name__ == "__main__":
    unittest.main()
