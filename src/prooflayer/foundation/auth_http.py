from __future__ import annotations

"""Reconstructed local-only HTTP authentication adapter.

This is intentionally NOT a replacement for the missing PostgreSQL auth
implementation. No public bootstrap or self-registration is exposed.
"""

import json
from dataclasses import dataclass
from typing import Mapping, Protocol
from urllib.parse import urlsplit

from .auth import AuthPrincipal, AuthenticationError, AuthService
from .tenant import TenantContext

MAX_REQUEST_BYTES = 16 * 1024
_COOKIE = "prooflayer_session"
_HEADERS = (("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"))


@dataclass(frozen=True)
class AuthHTTPResponse:
    status: int
    body: bytes
    headers: tuple[tuple[str, str], ...] = _HEADERS


class TenantDirectory(Protocol):
    def resolve_active_tenant(self, slug: str) -> TenantContext | None: ...


def _json(status: int, payload: dict, extra: tuple = ()) -> AuthHTTPResponse:
    return AuthHTTPResponse(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), _HEADERS + extra)


def _principal_json(principal: AuthPrincipal) -> dict:
    return {"id": principal.user_id, "tenant_id": principal.tenant_id,
            "email": principal.email, "display_name": principal.display_name,
            "role": principal.role}


class AuthHTTPAPI:
    def __init__(self, service: AuthService, tenants: TenantDirectory,
                 *, cookie_secure: bool = True) -> None:
        self.service = service
        self.tenants = tenants
        self.cookie_secure = cookie_secure
        self.organization_signup_enabled = False

    def _read_cookie(self, headers: Mapping[str, str]) -> tuple[TenantContext, str]:
        raw = headers.get("Cookie", "")
        values = [part.strip().split("=", 1)[1] for part in raw.split(";")
                  if part.strip().startswith(_COOKIE + "=")]
        if len(values) != 1 or "." not in values[0]:
            raise AuthenticationError("invalid session")
        tenant_id, token = values[0].split(".", 1)
        if not token or len(token) > 256:
            raise AuthenticationError("invalid session")
        try:
            return TenantContext(tenant_id), token
        except ValueError as exc:
            raise AuthenticationError("invalid session") from exc

    def authenticate_request(self, headers: Mapping[str, str]) -> AuthPrincipal:
        tenant, token = self._read_cookie(headers)
        return self.service.authenticate_session(tenant, token)

    def _cookie(self, value: str, *, clear: bool = False) -> tuple:
        flags = [f"{_COOKIE}={value}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if self.cookie_secure:
            flags.append("Secure")
        if clear:
            flags.append("Max-Age=0")
        return (("Set-Cookie", "; ".join(flags)),)

    def dispatch(self, method: str, target: str, headers: Mapping[str, str],
                 body: bytes = b"") -> AuthHTTPResponse:
        path = urlsplit(target).path
        routes = {"/v1/auth/login": "POST", "/v1/auth/me": "GET",
                  "/v1/auth/logout": "POST"}
        if path not in routes:
            return _json(404, {"error": "not_found"})
        if method.upper() != routes[path]:
            return _json(405, {"error": "method_not_allowed"}, (("Allow", routes[path]),))
        if len(body) > MAX_REQUEST_BYTES:
            return _json(413, {"error": "request_too_large"})
        if path == "/v1/auth/login":
            if headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                return _json(415, {"error": "unsupported_media_type"})
            try:
                payload = json.loads(body.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("object required")
                slug, email, password = (payload.get(k) for k in ("tenant_slug", "email", "password"))
                if not all(isinstance(x, str) and x for x in (slug, email, password)):
                    raise ValueError("invalid credential format")
                if max(map(len, (slug, email, password))) > 1024:
                    raise ValueError("field too long")
            except (ValueError, UnicodeError):
                return _json(400, {"error": "invalid_request"})
            context = self.tenants.resolve_active_tenant(slug)
            try:
                if context is None:
                    raise AuthenticationError("invalid credentials")
                session = self.service.authenticate(context, email, password)
            except AuthenticationError:
                return _json(401, {"error": "invalid_credentials_or_session"})
            return _json(200, {"user": _principal_json(session.principal)},
                         self._cookie(f"{context.tenant_id}.{session.token}"))
        try:
            principal = self.authenticate_request(headers)
        except AuthenticationError:
            return _json(401, {"error": "invalid_credentials_or_session"})
        if path == "/v1/auth/me":
            return _json(200, {"user": _principal_json(principal)})
        tenant, token = self._read_cookie(headers)
        self.service.revoke_session(tenant, token)
        return AuthHTTPResponse(204, b"", _HEADERS + self._cookie("", clear=True))


def auth_http_api_from_environment(*, connection_factory: object) -> AuthHTTPAPI:
    """Explicit opt-in for integration trials; default remains fail-closed.

    This flag must not be used for production until a PostgreSQL integration
    environment has verified RLS, expiration, revocation, and cookie security.
    """
    import os
    if os.environ.get("PROOFLAYER_EXPERIMENTAL_POSTGRES_AUTH") != "1":
        raise RuntimeError("Recovered PostgreSQL auth is experimental; refusing startup")
    from .postgres_auth import PostgresAuthService, PostgresTenantDirectory
    return AuthHTTPAPI(
        PostgresAuthService(connection_factory),
        PostgresTenantDirectory(connection_factory),
        cookie_secure=True,
    )
