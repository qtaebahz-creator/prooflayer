from __future__ import annotations

"""Read-only, tenant-scoped contract browser endpoints (reconstruction)."""

import json
from typing import Any, Mapping, Protocol
from urllib.parse import parse_qs, urlsplit

from .auth import AuthenticationError
from .auth_http import AuthHTTPAPI, AuthHTTPResponse
from .db import PostgresConnectionFactory
from .repositories import ContractRepository, EventRepository
from .tenant import TenantContext

HEADERS = (("Content-Type", "application/json; charset=utf-8"),
           ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"))
MAX_CONTRACTS = 1000
MAX_EVENTS = 100


def _response(status: int, payload: dict[str, Any], extra: tuple = ()) -> AuthHTTPResponse:
    return AuthHTTPResponse(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), HEADERS + extra)


def _summary(contract_id: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    # Never infer tenant_id from a client supplied parameter.
    return {"contractId": contract_id,
            "status": str(snapshot.get("status") or ""),
            "description": str(snapshot.get("description") or ""),
            "updatedAt": str(snapshot.get("updatedAt") or snapshot.get("updated_at") or "")}


def _detail(contract_id: str, snapshot: dict[str, Any]) -> dict[str, Any]:
    result = _summary(contract_id, snapshot)
    issuer = snapshot.get("issuer")
    permissions = snapshot.get("permissions")
    result["issuer"] = issuer if isinstance(issuer, dict) else {}
    result["permissions"] = permissions if isinstance(permissions, dict) else {}
    return result


class ContractCatalog(Protocol):
    def list_contracts(self, tenant: TenantContext) -> list[dict[str, Any]]: ...
    def get_contract(self, tenant: TenantContext, contract_id: str) -> dict[str, Any] | None: ...
    def get_events(self, tenant: TenantContext, contract_id: str) -> list[dict[str, Any]]: ...


class PostgresContractCatalog:
    def __init__(self, factory: PostgresConnectionFactory):
        self.factory = factory

    def list_contracts(self, tenant: TenantContext) -> list[dict[str, Any]]:
        with self.factory.session(tenant) as conn:
            repo = ContractRepository(conn, tenant)
            ids = repo.list_contract_ids()
            if len(ids) > MAX_CONTRACTS:
                raise OverflowError("contract list exceeds bounded response")
            return [_summary(contract_id, snap) for contract_id in ids
                    if (snap := repo.get_snapshot(contract_id)) is not None]

    def get_contract(self, tenant: TenantContext, contract_id: str) -> dict[str, Any] | None:
        with self.factory.session(tenant) as conn:
            snapshot = ContractRepository(conn, tenant).get_snapshot(contract_id)
            return _detail(contract_id, snapshot) if snapshot is not None else None

    def get_events(self, tenant: TenantContext, contract_id: str) -> list[dict[str, Any]]:
        with self.factory.session(tenant) as conn:
            # Existing EventRepository is tenant-scoped and returns ordered events.
            # Stop before returning unbounded amounts to the HTTP client.
            return EventRepository(conn, tenant).events_for(contract_id)


class ContractsHTTPAPI:
    def __init__(self, auth_api: AuthHTTPAPI, catalog: ContractCatalog):
        self.auth_api, self.catalog = auth_api, catalog

    def dispatch(self, method: str, target: str, headers: Mapping[str, str]) -> AuthHTTPResponse:
        parts = urlsplit(target)
        if parts.path not in ("/v1/contracts", "/v1/contracts/detail"):
            return _response(404, {"error": "not_found"})
        if method.upper() != "GET":
            return _response(405, {"error": "method_not_allowed"}, (("Allow", "GET"),))
        try:
            principal = self.auth_api.authenticate_request(headers)
        except AuthenticationError:
            return _response(401, {"error": "invalid_credentials_or_session"})
        tenant = TenantContext(principal.tenant_id)
        try:
            if parts.path == "/v1/contracts":
                contracts = self.catalog.list_contracts(tenant)
                if len(contracts) > MAX_CONTRACTS:
                    return _response(503, {"error": "contract_list_limit_exceeded"})
                return _response(200, {"contracts": contracts, "count": len(contracts)})
            params = parse_qs(parts.query, keep_blank_values=True)
            values = params.get("contract_id", [])
            if len(values) != 1 or not values[0] or len(values[0]) > 256:
                return _response(400, {"error": "invalid_contract_id"})
            contract_id = values[0]
            contract = self.catalog.get_contract(tenant, contract_id)
            if contract is None:
                return _response(404, {"error": "contract_not_found"})
            events = self.catalog.get_events(tenant, contract_id)
            return _response(200, {"contract": contract, "events": events[-MAX_EVENTS:],
                                   "eventsHaveMore": len(events) > MAX_EVENTS, "eventsLimit": MAX_EVENTS})
        except Exception:
            # Do not disclose DB errors or internal schema in HTTP responses.
            return _response(503, {"error": "contract_data_unavailable"})
