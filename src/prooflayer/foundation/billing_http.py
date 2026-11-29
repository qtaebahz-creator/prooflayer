from __future__ import annotations

"""HTTP surface for the current tenant's plan and subscription."""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol
from urllib.parse import urlsplit

from .auth import AuthenticationError
from .auth_http import AuthHTTPAPI, AuthHTTPResponse
from .billing import SubscriptionCatalog, SubscriptionNotFound
from .billing_persistence import IdempotencyConflict, LifecyclePersistenceError
from .tenant import TenantContext

_LOGGER = logging.getLogger(__name__)
_ADMIN_ROLES = frozenset({"owner", "admin"})


class SubscriptionLifecycleStore(Protocol):
    def expire_if_due(
        self,
        tenant: TenantContext,
        subscription_id: str,
        *,
        idempotency_key: str,
        now: datetime | None = None,
        actor_user_id: str | None = None,
    ) -> Any: ...

    def mark_past_due(
        self,
        tenant: TenantContext,
        subscription_id: str,
        *,
        idempotency_key: str,
        actor_user_id: str | None = None,
    ) -> Any: ...

    def cancel(
        self,
        tenant: TenantContext,
        subscription_id: str,
        *,
        at_period_end: bool,
        idempotency_key: str,
        actor_user_id: str | None = None,
    ) -> Any: ...

    def renew(
        self,
        tenant: TenantContext,
        subscription_id: str,
        *,
        period_start: datetime,
        period_end: datetime,
        idempotency_key: str,
        actor_user_id: str | None = None,
    ) -> Any: ...


def _response(status: int, payload: dict[str, Any]) -> AuthHTTPResponse:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return AuthHTTPResponse(
        status,
        body,
        (
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ),
    )


class BillingHTTPAPI:
    """Expose only allowlisted subscription data after session authentication."""

    def __init__(
        self,
        auth_api: AuthHTTPAPI,
        catalog: SubscriptionCatalog,
        lifecycle_store: SubscriptionLifecycleStore | None = None,
    ) -> None:
        self.auth_api = auth_api
        self.catalog = catalog
        self.lifecycle_store = lifecycle_store

    def dispatch(
        self,
        method: str,
        target: str,
        headers: Mapping[str, str],
        body: bytes = b"",
    ) -> AuthHTTPResponse:
        path = urlsplit(target).path
        read_paths = {"/v1/billing/plans", "/v1/billing/subscription"}
        command_paths = {
            "/v1/billing/subscription/cancel",
            "/v1/billing/subscription/expire",
            "/v1/billing/subscription/past-due",
            "/v1/billing/subscription/renew",
        }
        if path not in read_paths | command_paths:
            return _response(404, {"error": "not_found"})
        expected_method = "GET" if path in read_paths else "POST"
        if method.upper() != expected_method:
            return AuthHTTPResponse(
                405,
                b'{"error":"method_not_allowed"}',
                (
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Allow", expected_method),
                ),
            )
        try:
            principal = self.auth_api.authenticate_request(headers)
        except AuthenticationError:
            return _response(401, {"error": "invalid_credentials_or_session"})
        try:
            if path == "/v1/billing/plans":
                plans = [plan.as_json() for plan in self.catalog.list_plans()]
                return _response(200, {"plans": plans, "count": len(plans)})
            if path == "/v1/billing/subscription":
                subscription = self.catalog.get_current_subscription(
                    TenantContext(principal.tenant_id)
                )
                if subscription is None:
                    return _response(404, {"error": "subscription_not_found"})
                return _response(
                    200,
                    {
                        "subscription": subscription.as_json(
                            now=datetime.now(timezone.utc)
                        )
                    },
                )
            if self.lifecycle_store is None:
                return _response(503, {"error": "billing_lifecycle_unavailable"})
            if principal.role not in _ADMIN_ROLES:
                return _response(403, {"error": "insufficient_role"})
            payload = _json_body(headers, body)
            idempotency_key = _idempotency_key(headers)
            tenant = TenantContext(principal.tenant_id)
            if path == "/v1/billing/subscription/cancel":
                result = self.lifecycle_store.cancel(
                    tenant,
                    _string(payload, "subscriptionId", maximum=64),
                    at_period_end=_optional_boolean(payload, "atPeriodEnd"),
                    idempotency_key=idempotency_key,
                    actor_user_id=principal.user_id,
                )
            elif path == "/v1/billing/subscription/expire":
                result = self.lifecycle_store.expire_if_due(
                    tenant,
                    _string(payload, "subscriptionId", maximum=64),
                    idempotency_key=idempotency_key,
                    now=_optional_datetime(payload, "now"),
                    actor_user_id=principal.user_id,
                )
            elif path == "/v1/billing/subscription/past-due":
                result = self.lifecycle_store.mark_past_due(
                    tenant,
                    _string(payload, "subscriptionId", maximum=64),
                    idempotency_key=idempotency_key,
                    actor_user_id=principal.user_id,
                )
            else:
                result = self.lifecycle_store.renew(
                    tenant,
                    _string(payload, "subscriptionId", maximum=64),
                    period_start=_datetime(payload, "periodStart"),
                    period_end=_datetime(payload, "periodEnd"),
                    idempotency_key=idempotency_key,
                    actor_user_id=principal.user_id,
                )
            return _response(200, _lifecycle_result_json(result))
        except SubscriptionNotFound:
            return _response(404, {"error": "subscription_not_found"})
        except IdempotencyConflict:
            return _response(409, {"error": "idempotency_conflict"})
        except (ValueError, TypeError, json.JSONDecodeError):
            return _response(400, {"error": "invalid_request"})
        except LifecyclePersistenceError:
            return _response(409, {"error": "subscription_transition_rejected"})
        except Exception as exc:
            _LOGGER.error("Billing catalog request failed (%s)", type(exc).__name__)
            return _response(503, {"error": "billing_catalog_unavailable"})


def _json_body(headers: Mapping[str, str], body: bytes) -> dict[str, Any]:
    content_type = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise ValueError("application/json is required")
    decoded = json.loads(body.decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("request body must be a JSON object")
    return decoded


def _idempotency_key(headers: Mapping[str, str]) -> str:
    value = (headers.get("Idempotency-Key") or "").strip()
    if not value or len(value) > 255:
        raise ValueError("Idempotency-Key header is required")
    return value


def _string(payload: dict[str, Any], name: str, *, maximum: int) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _optional_boolean(payload: dict[str, Any], name: str) -> bool:
    value = payload.get(name, False)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _datetime(payload: dict[str, Any], name: str) -> datetime:
    value = _string(payload, name, maximum=64)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone offset")
    return parsed


def _optional_datetime(payload: dict[str, Any], name: str) -> datetime | None:
    if name not in payload or payload.get(name) is None:
        return None
    return _datetime(payload, name)


def _lifecycle_result_json(result: Any) -> dict[str, Any]:
    return {
        "subscription": result.subscription.as_json(now=datetime.now(timezone.utc)),
        "event": {
            "id": result.event_id,
            "type": result.event_type,
            "changed": bool(result.changed),
            "replayed": bool(result.replayed),
        },
    }
