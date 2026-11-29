from __future__ import annotations

"""Recovered PostgreSQL auth read/write layer for the reviewed 0001 schema.

No schema mutations, user registration, or owner bootstrap are implemented here.
All user/session queries run inside a transaction-scoped tenant context (RLS).
This is a reconstruction and needs real PostgreSQL integration tests before deployment.
"""

import hashlib
import secrets
from uuid import UUID, uuid4

from .auth import AuthPrincipal, AuthenticationError, IssuedSession, verify_password
from .db import PostgresConnectionFactory
from .tenant import TenantContext, require_tenant


def _uuid(value: object) -> str:
    return str(UUID(str(value)))


def _valid_postgres_text(value: str) -> bool:
    if "\x00" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class PostgresTenantDirectory:
    """Tenant discovery only; does not authorize a user's access to a tenant."""

    def __init__(self, factory: PostgresConnectionFactory) -> None:
        self.factory = factory

    def resolve_active_tenant(self, slug: str) -> TenantContext | None:
        if not isinstance(slug, str) or not slug or len(slug) > 120 or not _valid_postgres_text(slug):
            return None
        # tenants is a control-plane table, not governed by tenant RLS.
        with self.factory.session() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT id FROM tenants WHERE slug = %s AND status = 'active'",
                    (slug,),
                )
                row = cursor.fetchone()
        return TenantContext(_uuid(row[0])) if row else None


class PostgresAuthService:
    """Authenticate against tenant-scoped users and hashed persisted sessions."""

    def __init__(self, factory: PostgresConnectionFactory, *, session_hours: int = 8) -> None:
        if not isinstance(session_hours, int) or isinstance(session_hours, bool) or not (1 <= session_hours <= 24):
            raise ValueError("session_hours must be between 1 and 24")
        self.factory = factory
        self.session_hours = session_hours

    def authenticate(self, tenant: TenantContext, email: str, password: str) -> IssuedSession:
        tenant = require_tenant(tenant)
        if not isinstance(email, str) or not isinstance(password, str):
            raise AuthenticationError("invalid credentials")
        normalized = email.strip().lower()
        if (not normalized or len(normalized) > 320 or not _valid_postgres_text(normalized)
                or not password or len(password) > 1024):
            raise AuthenticationError("invalid credentials")
        with self.factory.session(tenant) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT id, email, role, display_name, password_hash
                       FROM users WHERE tenant_id = %s AND lower(email) = %s
                       AND status = 'active'
                       AND EXISTS (SELECT 1 FROM tenants t
                                   WHERE t.id = users.tenant_id AND t.status = 'active')""",
                    (tenant.tenant_id, normalized),
                )
                row = cursor.fetchone()
                if row is None or not row[4] or not verify_password(password, row[4]):
                    raise AuthenticationError("invalid credentials")
                principal = AuthPrincipal(_uuid(row[0]), tenant.tenant_id, row[1], row[2], row[3])
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode('ascii')).hexdigest()
                session_id = str(uuid4())
                # Database time is authoritative for expiration; returning it also
                # prevents client and database clocks from diverging.
                cursor.execute(
                    """INSERT INTO sessions (id, tenant_id, user_id, token_hash, expires_at)
                       VALUES (%s, %s, %s, %s, now() + (%s * interval '1 hour'))
                       RETURNING expires_at""",
                    (session_id, tenant.tenant_id, principal.user_id, token_hash, self.session_hours),
                )
                expiry = cursor.fetchone()[0]
        return IssuedSession(session_id, token, expiry, principal)

    def authenticate_session(self, tenant: TenantContext, token: str) -> AuthPrincipal:
        tenant = require_tenant(tenant)
        if not isinstance(token, str) or not token or len(token) > 256 or not token.isascii():
            raise AuthenticationError("session is invalid or expired")
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        with self.factory.session(tenant) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """SELECT u.id, u.email, u.role, u.display_name
                       FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id
                         AND u.id = s.user_id
                       JOIN tenants t ON t.id = s.tenant_id
                       WHERE s.tenant_id = %s AND s.token_hash = %s
                         AND s.revoked_at IS NULL AND s.expires_at > now()
                         AND u.status = 'active' AND t.status = 'active'""",
                    (tenant.tenant_id, token_hash),
                )
                row = cursor.fetchone()
        if not row:
            raise AuthenticationError("session is invalid or expired")
        return AuthPrincipal(_uuid(row[0]), tenant.tenant_id, row[1], row[2], row[3])

    def revoke_session(self, tenant: TenantContext, token: str) -> None:
        tenant = require_tenant(tenant)
        if not isinstance(token, str) or not token or len(token) > 256 or not token.isascii():
            raise AuthenticationError("session is invalid or expired")
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        with self.factory.session(tenant) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """UPDATE sessions SET revoked_at = now()
                       WHERE tenant_id = %s AND token_hash = %s AND revoked_at IS NULL""",
                    (tenant.tenant_id, token_hash),
                )
