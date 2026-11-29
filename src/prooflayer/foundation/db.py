from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

from .tenant import TenantContext, require_tenant


class DatabaseConfigurationError(RuntimeError):
    """Raised when the optional PostgreSQL runtime is not configured."""


@dataclass(frozen=True, slots=True)
class PostgresConfig:
    dsn: str

    @classmethod
    def from_environment(cls, environ: dict[str, str] | None = None) -> "PostgresConfig":
        values = environ if environ is not None else __import__("os").environ
        dsn = values.get("DATABASE_URL", "").strip()
        if not dsn:
            raise DatabaseConfigurationError("DATABASE_URL is required for PostgreSQL")
        return cls(dsn=dsn)


class PostgresConnectionFactory:
    """Lazy psycopg connector; importing v0.7 does not require psycopg."""

    def __init__(self, config: PostgresConfig) -> None:
        self.config = config

    def connect(self) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise DatabaseConfigurationError(
                "psycopg is required only when the PostgreSQL adapter is used; "
                "install prooflayer-starter[postgres]"
            ) from exc
        return psycopg.connect(self.config.dsn)

    @contextmanager
    def session(self, tenant: TenantContext | None = None) -> Iterator[Any]:
        """Open a transaction and set the transaction-local tenant context.

        The context is optional only for control-plane work such as creating a
        tenant. Repository operations require it separately and refuse to run
        without one.
        """

        connection = self.connect()
        try:
            with connection.transaction():
                if tenant is not None:
                    set_transaction_tenant(connection, tenant)
                yield connection
        finally:
            connection.close()


def set_transaction_tenant(connection: Any, tenant: TenantContext) -> None:
    """Set the PostgreSQL RLS context without interpolating tenant input."""

    context = require_tenant(tenant)
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT set_config('app.tenant_id', %s, true)",
            (context.tenant_id,),
        )


def apply_migration_file(connection: Any, sql: str, migration_id: str) -> None:
    """Apply one already-reviewed SQL migration.

    This helper is intentionally not called by application startup. v0.7 does
    not silently upgrade a database; an operator must run reviewed migrations
    in a controlled deployment workflow.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                migration_id TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )
        cursor.execute(
            "SELECT 1 FROM schema_migrations WHERE migration_id = %s",
            (migration_id,),
        )
        if cursor.fetchone() is not None:
            return
        cursor.execute(sql)
        cursor.execute(
            "INSERT INTO schema_migrations(migration_id) VALUES (%s)",
            (migration_id,),
        )
