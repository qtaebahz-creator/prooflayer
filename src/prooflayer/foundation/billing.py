from __future__ import annotations

"""Recovered billing *domain* for ProofLayer.

This module reconstructs only plan/subscription representation and a tenant-isolated,
in-memory catalog. It does NOT implement PostgreSQL persistence or payments.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol

from .tenant import TenantContext, require_tenant


class SubscriptionNotFound(LookupError):
    """No subscription belongs to the authenticated tenant."""


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("subscription timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class BillingPlan:
    code: str
    display_name: str
    description: str
    status: str
    monthly_price_minor: int
    currency: str
    trial_days: int
    limits: Mapping[str, int]

    def __post_init__(self) -> None:
        if not self.code or not self.code.isascii() or not all(c.isalnum() or c in '-_' for c in self.code):
            raise ValueError("invalid plan code")
        if self.status not in {"active", "archived"}:
            raise ValueError("invalid plan status")
        if isinstance(self.monthly_price_minor, bool) or not isinstance(self.monthly_price_minor, int) or self.monthly_price_minor < 0:
            raise ValueError("invalid monthly price")
        if isinstance(self.trial_days, bool) or not isinstance(self.trial_days, int) or self.trial_days < 0:
            raise ValueError("invalid trial duration")
        if not isinstance(self.currency, str) or len(self.currency) != 3 or not self.currency.isalpha() or not self.currency.isascii():
            raise ValueError("currency must be a three-letter code")
        if any(not isinstance(k, str) or not k or isinstance(v, bool) or not isinstance(v, int) or v < 0 for k, v in self.limits.items()):
            raise ValueError("limits must contain non-negative integers")
        object.__setattr__(self, "currency", self.currency.upper())
        object.__setattr__(self, "limits", dict(self.limits))

    def as_json(self) -> dict[str, Any]:
        return {
            "code": self.code, "displayName": self.display_name,
            "description": self.description, "status": self.status,
            "monthlyPriceMinor": self.monthly_price_minor,
            "currency": self.currency, "trialDays": self.trial_days,
            "limits": dict(self.limits),
        }


@dataclass(frozen=True, slots=True)
class TenantSubscription:
    subscription_id: str
    tenant_id: str
    plan: BillingPlan
    status: str
    starts_at: datetime
    current_period_start: datetime
    current_period_end: datetime
    cancel_at_period_end: bool

    def __post_init__(self) -> None:
        if not self.subscription_id or len(self.subscription_id) > 64:
            raise ValueError("invalid subscription id")
        normalized = require_tenant(TenantContext(self.tenant_id)).tenant_id
        object.__setattr__(self, "tenant_id", normalized)
        if self.status not in {"trialing", "active", "past_due", "canceled", "expired"}:
            raise ValueError("invalid subscription status")
        starts, period_start, period_end = map(_utc, (self.starts_at, self.current_period_start, self.current_period_end))
        if starts > period_start or period_start >= period_end:
            raise ValueError("invalid subscription period")
        object.__setattr__(self, "starts_at", starts)
        object.__setattr__(self, "current_period_start", period_start)
        object.__setattr__(self, "current_period_end", period_end)

    def as_json(self, *, now: datetime | None = None) -> dict[str, Any]:
        now = _utc(now or datetime.now(timezone.utc))
        return {
            "subscriptionId": self.subscription_id,
            "tenantId": self.tenant_id,
            "plan": self.plan.as_json(),
            "status": self.status,
            "startsAt": _iso(self.starts_at),
            "currentPeriodStart": _iso(self.current_period_start),
            "currentPeriodEnd": _iso(self.current_period_end),
            "cancelAtPeriodEnd": self.cancel_at_period_end,
            "periodEnded": now >= self.current_period_end,
        }


class SubscriptionCatalog(Protocol):
    def list_plans(self) -> list[BillingPlan]: ...
    def get_current_subscription(self, tenant: TenantContext) -> TenantSubscription | None: ...


class InMemorySubscriptionCatalog:
    """Test-only store. Never use for SaaS persistence or billing transitions."""

    def __init__(self, plans: list[BillingPlan], subscriptions: list[TenantSubscription]):
        if len({p.code for p in plans}) != len(plans):
            raise ValueError("duplicate plan")
        self._plans = tuple(plans)
        self._subscriptions: dict[str, TenantSubscription] = {}
        codes = {p.code for p in plans}
        for subscription in subscriptions:
            if subscription.plan.code not in codes:
                raise ValueError("subscription refers to unknown plan")
            if subscription.tenant_id in self._subscriptions:
                raise ValueError("multiple current subscriptions for one tenant")
            self._subscriptions[subscription.tenant_id] = subscription

    def list_plans(self) -> list[BillingPlan]:
        return list(self._plans)

    def get_current_subscription(self, tenant: TenantContext) -> TenantSubscription | None:
        return self._subscriptions.get(require_tenant(tenant).tenant_id)
