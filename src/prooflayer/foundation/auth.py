from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from .tenant import TenantContext, require_tenant


class AuthenticationError(RuntimeError):
    """Raised for an invalid or expired development session."""


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    user_id: str
    tenant_id: str
    email: str
    role: str
    display_name: str = ""


@dataclass(frozen=True, slots=True)
class IssuedSession:
    session_id: str
    token: str
    expires_at: datetime
    principal: AuthPrincipal


def hash_password(password: str, *, iterations: int = 310_000) -> str:
    if len(password) < 12:
        raise ValueError("development password must contain at least 12 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iteration_text, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iteration_text)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), iterations
        )
        return hmac.compare_digest(actual, expected)
    except (TypeError, ValueError):
        return False


class InMemoryAuthStore:
    """Test/local auth store; it is not a production identity provider."""

    def __init__(self) -> None:
        self.users: dict[tuple[str, str], tuple[AuthPrincipal, str]] = {}
        self.sessions: dict[tuple[str, str], IssuedSession] = {}


class AuthService:
    """Small tenant-scoped auth seam pending OIDC/OAuth2 integration."""

    def __init__(self, store: InMemoryAuthStore, *, session_hours: int = 8) -> None:
        self.store = store
        self.session_hours = session_hours

    def register_local_user(
        self,
        tenant: TenantContext,
        email: str,
        password: str,
        *,
        role: str = "member",
        display_name: str = "",
    ) -> AuthPrincipal:
        context = require_tenant(tenant)
        normalized = email.strip().lower()
        if not normalized or "@" not in normalized:
            raise ValueError("email must be a non-empty address")
        key = (context.tenant_id, normalized)
        if key in self.store.users:
            raise AuthenticationError("user already exists in this tenant")
        principal = AuthPrincipal(str(uuid4()), context.tenant_id, normalized, role, display_name)
        self.store.users[key] = (principal, hash_password(password))
        return principal

    def authenticate(self, tenant: TenantContext, email: str, password: str) -> IssuedSession:
        context = require_tenant(tenant)
        key = (context.tenant_id, email.strip().lower())
        record = self.store.users.get(key)
        if record is None or not verify_password(password, record[1]):
            raise AuthenticationError("invalid credentials")
        principal = record[0]
        token = secrets.token_urlsafe(32)
        issued = IssuedSession(
            session_id=str(uuid4()),
            token=token,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=self.session_hours),
            principal=principal,
        )
        self.store.sessions[(context.tenant_id, hashlib.sha256(token.encode()).hexdigest())] = issued
        return issued

    def authenticate_session(self, tenant: TenantContext, token: str) -> AuthPrincipal:
        context = require_tenant(tenant)
        session = self.store.sessions.get(
            (context.tenant_id, hashlib.sha256(token.encode()).hexdigest())
        )
        if session is None or session.expires_at <= datetime.now(timezone.utc):
            raise AuthenticationError("session is invalid or expired")
        return session.principal

    def bootstrap_first_owner(
        self, tenant: TenantContext, email: str, password: str, *, display_name: str = ""
    ) -> AuthPrincipal:
        """Test/local bootstrap only. Never exposed as a public HTTP endpoint."""
        context = require_tenant(tenant)
        if any(key[0] == context.tenant_id for key in self.store.users):
            raise AuthenticationError("tenant already has a user")
        return self.register_local_user(
            context, email, password, role="owner", display_name=display_name
        )

    def revoke_session(self, tenant: TenantContext, token: str) -> None:
        context = require_tenant(tenant)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.store.sessions.pop((context.tenant_id, digest), None)
