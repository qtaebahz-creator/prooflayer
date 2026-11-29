from __future__ import annotations

"""Tenant-scoped hash-chain check; unsigned reports only until signing is recovered."""

import json
from datetime import timezone
from typing import Any, Mapping, Protocol
from urllib.parse import urlsplit

from ..ledger import ZERO_HASH, sha256_json
from .auth import AuthenticationError
from .auth_http import AuthHTTPAPI, AuthHTTPResponse
from .db import PostgresConnectionFactory
from .tenant import TenantContext
from .signed_report_verify import ReportValidationError, parse_report, verify_signed_report

HEADERS = (("Content-Type", "application/json; charset=utf-8"),
           ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"))
VERIFICATION_LIMIT = 10000


def _response(status: int, payload: dict[str, Any], extra: tuple = ()) -> AuthHTTPResponse:
    return AuthHTTPResponse(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), HEADERS + extra)


class EventIntegrityCatalog(Protocol):
    def fetch_chain(self, tenant: TenantContext, limit: int) -> tuple[list[dict[str, Any]], bool]: ...


class PostgresEventIntegrityCatalog:
    def __init__(self, factory: PostgresConnectionFactory):
        self.factory = factory

    def fetch_chain(self, tenant: TenantContext, limit: int) -> tuple[list[dict[str, Any]], bool]:
        # RLS scope and the single chain query share one transaction.
        with self.factory.session(tenant) as conn:
            with conn.cursor() as cursor:
                cursor.execute("""SELECT sequence, timestamp, contract_id, event_type,
                                      payload_json, previous_hash, hash
                               FROM events WHERE tenant_id = %s ORDER BY sequence LIMIT %s""",
                               (tenant.tenant_id, limit + 1))
                rows = cursor.fetchall()
        beyond = len(rows) > limit
        events = []
        for seq, stamp, cid, kind, payload, prev, digest in rows[:limit]:
            events.append({"sequence": int(seq), "timestamp": stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                           "contractId": str(cid), "type": str(kind),
                           "payload": payload if isinstance(payload, dict) else json.loads(payload),
                           "previousHash": str(prev), "hash": str(digest)})
        return events, beyond


def verify_chain(events: list[dict[str, Any]], beyond: bool, *, limit: int = VERIFICATION_LIMIT) -> dict[str, Any]:
    if beyond:
        return {"status": "not_checked", "checkedEvents": 0, "verificationLimit": limit}
    previous = ZERO_HASH
    for index, event in enumerate(events, start=1):
        sequence = event.get("sequence")
        material = {key: value for key, value in event.items() if key != "hash"}
        if (type(sequence) is not int or sequence != index or
                event.get("previousHash") != previous or
                event.get("hash") != sha256_json(material)):
            return {"status": "failed", "checkedEvents": index - 1, "failedSequence": sequence if type(sequence) is int else index}
        previous = event["hash"]
    return {"status": "verified", "checkedEvents": len(events), "rootHash": previous}


class EventIntegrityHTTPAPI:
    def __init__(self, auth_api: AuthHTTPAPI, catalog: EventIntegrityCatalog, *, pinned_keyring: dict[str, Any] | None = None):
        self.auth_api, self.catalog = auth_api, catalog
        self.pinned_keyring = pinned_keyring

    def dispatch(self, method: str, target: str, headers: Mapping[str, str], body: bytes = b"") -> AuthHTTPResponse:
        path = urlsplit(target).path
        paths = {"/v1/events/integrity", "/v1/events/integrity/report", "/v1/events/integrity/report/verify"}
        if path not in paths:
            return _response(404, {"error": "not_found"})
        expected = "POST" if path.endswith("/verify") else "GET"
        if method.upper() != expected:
            return _response(405, {"error": "method_not_allowed"}, (("Allow", expected),))
        try:
            principal = self.auth_api.authenticate_request(headers)
        except AuthenticationError:
            return _response(401, {"error": "invalid_credentials_or_session"})
        if path.endswith("/verify"):
            # No client-supplied keyring; verification is explicitly opt-in.
            if self.pinned_keyring is None:
                return _response(503, {"error": "pinned_trust_not_configured"})
            if len(body) > 16384:
                return _response(413, {"error": "request_too_large"})
            if headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                return _response(415, {"error": "unsupported_media_type"})
            try:
                result = verify_signed_report(parse_report(body), TenantContext(principal.tenant_id), self.pinned_keyring)
            except ReportValidationError:
                return _response(422, {"error": "invalid_or_untrusted_signed_report"})
            return _response(200, result)
        try:
            tenant = TenantContext(principal.tenant_id)
            events, beyond = self.catalog.fetch_chain(tenant, VERIFICATION_LIMIT)
            outcome = verify_chain(events, beyond)
            if path.endswith("/report"):
                return _response(200, {"format": "prooflayer-event-integrity-report/0.1",
                                       "tenantId": tenant.tenant_id, "signed": False,
                                       "signature": None, **outcome})
            return _response(200, outcome)
        except Exception:
            return _response(503, {"error": "event_integrity_unavailable"})
