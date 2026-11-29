from __future__ import annotations

"""Pure, side-effect-free subscription transition previews.

NOT a durable lifecycle store, payment processor or migration. The HTTP write
endpoints must remain disabled until transaction-safe PostgreSQL persistence is
reviewed and tested with a real constrained application role.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from typing import Any

from .billing import TenantSubscription, _utc
from .tenant import TenantContext, require_tenant


class TransitionRejected(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TransitionPreview:
    resulting_subscription: TenantSubscription
    event_type: str
    request_digest: str
    changed: bool


def request_digest(tenant: TenantContext, subscription_id: str, action: str,
                   arguments: dict[str, Any]) -> str:
    context = require_tenant(tenant)
    if not subscription_id or not isinstance(action, str) or not action:
        raise ValueError('subscription and action required')
    def normalized(v: Any) -> Any:
        if isinstance(v, datetime):
            return _utc(v).isoformat()
        if isinstance(v, dict):
            return {k: normalized(val) for k, val in v.items()}
        if isinstance(v, (str, bool, int)) or v is None:
            return v
        raise ValueError('unsupported request argument')
    encoded = json.dumps({'tenant': context.tenant_id, 'subscription': subscription_id,
                          'action': action, 'arguments': normalized(arguments)},
                         sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return sha256(encoded.encode('utf-8')).hexdigest()


def preview_transition(subscription: TenantSubscription, tenant: TenantContext,
                       action: str, *, now: datetime,
                       at_period_end: bool = False,
                       period_start: datetime | None = None,
                       period_end: datetime | None = None) -> TransitionPreview:
    context = require_tenant(tenant)
    if context.tenant_id != subscription.tenant_id:
        raise TransitionRejected('tenant mismatch')
    now = _utc(now)
    if action not in {'cancel', 'renew', 'past_due', 'expire'}:
        raise TransitionRejected('unknown action')
    arguments: dict[str, Any] = {}
    if action == 'cancel':
        if not isinstance(at_period_end, bool):
            raise TransitionRejected('at_period_end must be boolean')
        arguments['at_period_end'] = at_period_end
        if subscription.status in {'canceled', 'expired'}:
            raise TransitionRejected('terminal subscription')
        if at_period_end:
            if now >= subscription.current_period_end:
                raise TransitionRejected('period already ended')
            updated = replace(subscription, cancel_at_period_end=True)
        else:
            updated = replace(subscription, status='canceled', cancel_at_period_end=False)
        event = 'canceled'
    elif action == 'past_due':
        if subscription.status not in {'active', 'trialing'}:
            raise TransitionRejected('past_due requires active or trialing')
        updated = replace(subscription, status='past_due')
        event = 'past_due'
    elif action == 'expire':
        if subscription.status in {'canceled', 'expired'}:
            raise TransitionRejected('terminal subscription')
        if now < subscription.current_period_end:
            raise TransitionRejected('period has not ended')
        updated = replace(subscription, status='expired', cancel_at_period_end=False)
        event = 'expired'
    else:
        if subscription.status not in {'active', 'trialing', 'past_due'}:
            raise TransitionRejected('terminal subscription')
        if subscription.cancel_at_period_end:
            raise TransitionRejected('pending cancellation')
        if period_start is None or period_end is None:
            raise TransitionRejected('period timestamps required')
        start, end = _utc(period_start), _utc(period_end)
        if start < subscription.current_period_end or end <= start:
            raise TransitionRejected('renewal period must follow current period')
        arguments.update({'period_start': start, 'period_end': end})
        updated = replace(subscription, status='active',
                          current_period_start=start, current_period_end=end)
        event = 'renewed'
    return TransitionPreview(updated, event,
                             request_digest(context, subscription.subscription_id, action, arguments),
                             changed=updated != subscription)
