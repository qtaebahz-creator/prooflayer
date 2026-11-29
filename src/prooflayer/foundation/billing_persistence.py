from __future__ import annotations

"""Phase 5 reconstructed read-only PostgreSQL billing adapter.

IMPORTANT: the historical v0.9 billing DDL is unavailable. This module targets
only the *draft* Phase 5 schema. It never applies migrations or writes billing
state. Lifecycle transitions remain explicitly disabled.
"""

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from .billing import BillingPlan, TenantSubscription
from .db import PostgresConnectionFactory
from .tenant import TenantContext, require_tenant


class IdempotencyConflict(Exception):
    pass


class LifecyclePersistenceError(Exception):
    pass


class PostgresSubscriptionCatalog:
    """Read plans and current subscription with RLS transaction scoping."""

    def __init__(self, factory: PostgresConnectionFactory) -> None:
        self.factory = factory

    @staticmethod
    def _limits(value: Any) -> dict[str, int]:
        if isinstance(value, str):
            value = json.loads(value)
        if not isinstance(value, Mapping):
            raise ValueError('plan limits must be an object')
        return dict(value)

    @classmethod
    def _plan(cls, row: tuple[Any, ...]) -> BillingPlan:
        return BillingPlan(
            code=row[0], display_name=row[1], description=row[2],
            status=row[3], monthly_price_minor=row[4], currency=row[5],
            trial_days=row[6], limits=cls._limits(row[7]),
        )

    def list_plans(self) -> list[BillingPlan]:
        # Only globally visible plan metadata, never tenant-owned subscriptions.
        with self.factory.session() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT code, display_name, description, status,
                              monthly_price_minor, currency, trial_days, limits_json
                       FROM billing_plans ORDER BY code"""
                )
                rows = cursor.fetchall()
        return [self._plan(row) for row in rows]

    def get_current_subscription(self, tenant: TenantContext) -> TenantSubscription | None:
        context = require_tenant(tenant)
        with self.factory.session(context) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT s.subscription_id, s.tenant_id, s.status, s.starts_at,
                              s.current_period_start, s.current_period_end,
                              s.cancel_at_period_end,
                              p.code, p.display_name, p.description, p.status,
                              p.monthly_price_minor, p.currency, p.trial_days, p.limits_json
                       FROM tenant_subscriptions AS s
                       JOIN billing_plans AS p ON p.code = s.plan_code
                       WHERE s.tenant_id = %s AND s.is_current = TRUE
                       LIMIT 2""",
                    (context.tenant_id,),
                )
                rows = cursor.fetchall()
        if not rows:
            return None
        if len(rows) != 1:
            raise LifecyclePersistenceError('ambiguous current subscription')
        row = rows[0]
        if str(row[1]) != context.tenant_id:
            # Defense in depth, even if a fake or malfunctioning DB leaks rows.
            raise LifecyclePersistenceError('tenant boundary mismatch')
        return TenantSubscription(
            subscription_id=str(row[0]), tenant_id=context.tenant_id,
            plan=self._plan(row[7:15]), status=row[2], starts_at=row[3],
            current_period_start=row[4], current_period_end=row[5],
            cancel_at_period_end=row[6],
        )


class PostgresSubscriptionLifecycleStore:
    """Fail-closed until the original transition contract is recovered and reviewed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError('Billing lifecycle writes are disabled pending reviewed migration and transition semantics')
