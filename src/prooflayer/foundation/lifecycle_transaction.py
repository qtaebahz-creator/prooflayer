from __future__ import annotations

"""STAGING-ONLY transaction implementation targeting *draft* billing schema.

Not wired to HTTP, application bootstrap or production DB. The historical billing
contract is missing. This design requires a disposable PostgreSQL integration
run and security review before it may be enabled.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from typing import Any
from uuid import uuid4

from .billing import BillingPlan, TenantSubscription, SubscriptionNotFound, _utc
from .billing_persistence import IdempotencyConflict, LifecyclePersistenceError, PostgresSubscriptionCatalog
from .db import PostgresConnectionFactory
from .lifecycle_preview import preview_transition, request_digest, TransitionRejected
from .tenant import TenantContext, require_tenant


@dataclass(frozen=True)
class LifecycleResult:
    subscription: TenantSubscription
    event_id: str
    event_type: str
    changed: bool
    replayed: bool


def _parse_subscription(data: dict[str, Any]) -> TenantSubscription:
    plan = data['plan']
    return TenantSubscription(
        subscription_id=data['subscriptionId'], tenant_id=data['tenantId'],
        plan=BillingPlan(plan['code'], plan['displayName'], plan['description'],
                         plan['status'], plan['monthlyPriceMinor'], plan['currency'],
                         plan['trialDays'], plan['limits']),
        status=data['status'], starts_at=datetime.fromisoformat(data['startsAt'].replace('Z', '+00:00')),
        current_period_start=datetime.fromisoformat(data['currentPeriodStart'].replace('Z', '+00:00')),
        current_period_end=datetime.fromisoformat(data['currentPeriodEnd'].replace('Z', '+00:00')),
        cancel_at_period_end=data['cancelAtPeriodEnd'],
    )


class StagingPostgresLifecycleStore:
    """Atomic lifecycle transitions using RLS, advisory locks and row locks.

    Enable only for disposable staging databases with reviewed draft DDL.
    Application HTTP intentionally does NOT instantiate this implementation.
    """

    def __init__(self, factory: PostgresConnectionFactory, *, disposable_staging_acknowledged: bool = False):
        if disposable_staging_acknowledged is not True:
            raise RuntimeError('Refusing lifecycle writes without disposable staging acknowledgement')
        self.factory = factory

    @staticmethod
    def _validate_key(key: str) -> str:
        if not isinstance(key, str) or not 1 <= len(key) <= 255 or key != key.strip():
            raise ValueError('invalid idempotency key')
        return key

    def transition(self, tenant: TenantContext, subscription_id: str, action: str, *,
                   idempotency_key: str, now: datetime | None = None,
                   at_period_end: bool = False, period_start: datetime | None = None,
                   period_end: datetime | None = None,
                   actor_user_id: str | None = None) -> LifecycleResult:
        ctx = require_tenant(tenant)
        key = self._validate_key(idempotency_key)
        if not isinstance(subscription_id, str) or not 1 <= len(subscription_id) <= 64:
            raise ValueError('invalid subscription id')
        if action not in {'renew', 'cancel', 'past_due', 'expire'}:
            raise ValueError('unsupported action')
        if action == 'cancel' and not isinstance(at_period_end, bool):
            raise ValueError('at_period_end must be boolean')
        if action == 'renew' and (period_start is None or period_end is None):
            raise ValueError('period timestamps required')
        # Request identity deliberately excludes the server's current clock.
        arguments = ({'period_start': _utc(period_start), 'period_end': _utc(period_end)}
                     if action == 'renew' else {'at_period_end': at_period_end}
                     if action == 'cancel' else {})
        digest = request_digest(ctx, subscription_id, action, arguments)
        current_time = _utc(now or datetime.now(timezone.utc))
        # Tenant-scoped advisory locks serialize same-key requests even before
        # the subscription row is locked. Hash is a *lock key*, not a secret.
        lock_bytes = sha256((ctx.tenant_id + '\x00' + key).encode()).digest()[:8]
        lock_id = int.from_bytes(lock_bytes, 'big', signed=True)
        with self.factory.session(ctx) as connection:
            with connection.cursor() as cur:
                cur.execute('SELECT pg_advisory_xact_lock(%s)', (lock_id,))
                cur.execute('''SELECT event_id, request_digest, event_type, event_json
                               FROM billing_lifecycle_events
                               WHERE tenant_id=%s AND idempotency_key=%s''',
                            (ctx.tenant_id, key))
                duplicate = cur.fetchone()
                if duplicate is not None:
                    if str(duplicate[1]) != digest:
                        raise IdempotencyConflict('idempotency key reused for a different request')
                    payload = duplicate[3]
                    if isinstance(payload, str):
                        payload = json.loads(payload)
                    snapshot = _parse_subscription(payload['subscription'])
                    if snapshot.tenant_id != ctx.tenant_id or snapshot.subscription_id != subscription_id:
                        raise LifecyclePersistenceError('invalid stored event snapshot boundary')
                    return LifecycleResult(snapshot, str(duplicate[0]), str(duplicate[2]), bool(payload['changed']), True)

                # Same subscription's distinct keys are serialized via FOR UPDATE.
                cur.execute('''SELECT s.subscription_id, s.tenant_id, s.status, s.starts_at,
                                      s.current_period_start, s.current_period_end,
                                      s.cancel_at_period_end,
                                      p.code, p.display_name, p.description, p.status,
                                      p.monthly_price_minor, p.currency, p.trial_days, p.limits_json
                               FROM tenant_subscriptions s
                               JOIN billing_plans p ON p.code=s.plan_code
                               WHERE s.tenant_id=%s AND s.subscription_id=%s AND s.is_current=TRUE
                               FOR UPDATE OF s''', (ctx.tenant_id, subscription_id))
                row = cur.fetchone()
                if row is None:
                    raise SubscriptionNotFound('subscription not found')
                if str(row[1]) != ctx.tenant_id:
                    raise LifecyclePersistenceError('database returned another tenant')
                original = TenantSubscription(
                    str(row[0]), ctx.tenant_id, PostgresSubscriptionCatalog._plan(row[7:15]),
                    row[2], row[3], row[4], row[5], row[6])
                try:
                    preview = preview_transition(original, ctx, action, now=current_time,
                        at_period_end=at_period_end, period_start=period_start, period_end=period_end)
                except TransitionRejected as exc:
                    raise LifecyclePersistenceError('transition not allowed') from exc
                updated = preview.resulting_subscription
                if not preview.changed:
                    raise LifecyclePersistenceError('no-op transition refused')
                cur.execute('''UPDATE tenant_subscriptions
                               SET status=%s, current_period_start=%s,
                                   current_period_end=%s, cancel_at_period_end=%s,
                                   version=version+1, updated_at=now()
                               WHERE tenant_id=%s AND subscription_id=%s AND is_current=TRUE''',
                            (updated.status, updated.current_period_start,
                             updated.current_period_end, updated.cancel_at_period_end,
                             ctx.tenant_id, subscription_id))
                if cur.rowcount != 1:
                    raise LifecyclePersistenceError('subscription update did not affect exactly one row')
                event_id = str(uuid4())
                payload = json.dumps({'subscription': updated.as_json(now=current_time), 'changed': preview.changed},
                                     sort_keys=True, separators=(',', ':'))
                cur.execute('''INSERT INTO billing_lifecycle_events
                               (event_id, tenant_id, subscription_id, idempotency_key,
                                event_type, request_digest, actor_user_id, event_json)
                               VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb)''',
                            (event_id, ctx.tenant_id, subscription_id, key, preview.event_type,
                             digest, actor_user_id, payload))
                if cur.rowcount != 1:
                    raise LifecyclePersistenceError('event insert did not affect exactly one row')
        return LifecycleResult(updated, event_id, preview.event_type, True, False)

    def cancel(self, tenant, subscription_id, *, at_period_end, idempotency_key, actor_user_id=None):
        return self.transition(tenant, subscription_id, 'cancel', at_period_end=at_period_end,
                               idempotency_key=idempotency_key, actor_user_id=actor_user_id)

    def renew(self, tenant, subscription_id, *, period_start, period_end, idempotency_key, actor_user_id=None):
        return self.transition(tenant, subscription_id, 'renew', period_start=period_start,
                               period_end=period_end, idempotency_key=idempotency_key,
                               actor_user_id=actor_user_id)

    def mark_past_due(self, tenant, subscription_id, *, idempotency_key, actor_user_id=None):
        return self.transition(tenant, subscription_id, 'past_due', idempotency_key=idempotency_key,
                               actor_user_id=actor_user_id)

    def expire_if_due(self, tenant, subscription_id, *, idempotency_key, now=None, actor_user_id=None):
        return self.transition(tenant, subscription_id, 'expire', idempotency_key=idempotency_key,
                               now=now, actor_user_id=actor_user_id)
