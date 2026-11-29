"""Seed Phase21 fresh disposable database; never point at an existing database."""
from __future__ import annotations

import os
from uuid import uuid4
import psycopg
from psycopg import sql

from prooflayer.foundation.auth import hash_password


def main():
    admin_pwd = os.environ["PROOFLAYER_P21_ADMIN_PASSWORD"]
    app_pwd = os.environ["PROOFLAYER_P21_APP_PASSWORD"]
    with psycopg.connect(host="postgres", user="phase21_admin", password=admin_pwd,
                         dbname="prooflayer_phase21_disposable") as conn:
        # Fail closed: a fresh database should contain no users and no prior tenant data.
        if conn.execute("SELECT count(*) FROM tenants").fetchone()[0] != 0:
            raise RuntimeError("Phase21 seed refuses nonempty tenants table")
        conn.execute(sql.SQL("CREATE ROLE phase21_app LOGIN NOSUPERUSER NOBYPASSRLS "
                             "NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}")
                     .format(sql.Literal(app_pwd)))
        conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
        conn.execute("GRANT USAGE ON SCHEMA public TO phase21_app")
        conn.execute("GRANT SELECT (id, slug, status) ON tenants TO phase21_app")
        conn.execute("GRANT SELECT ON users, sessions, contracts TO phase21_app")
        conn.execute("GRANT INSERT ON sessions TO phase21_app")
        conn.execute("GRANT UPDATE (revoked_at) ON sessions TO phase21_app")
        for label in ("a", "b"):
            tenant_id, user_id = uuid4(), uuid4()
            password = os.environ[f"PROOFLAYER_P21_TENANT_{label.upper()}_PASSWORD"]
            conn.execute("INSERT INTO tenants (id, slug, display_name) VALUES (%s, %s, %s)",
                         (tenant_id, f"phase21-{label}", f"Phase21 disposable {label.upper()}"))
            conn.execute("""INSERT INTO users (id, tenant_id, email, display_name, role, password_hash)
                         VALUES (%s, %s, %s, %s, 'owner', %s)""",
                         (user_id, tenant_id, f"user@phase21-{label}.test", label.upper(), hash_password(password)))
            conn.execute("INSERT INTO contracts (tenant_id, contract_id, snapshot_json) VALUES (%s,%s,%s)",
                         (tenant_id, f"only-{label}", psycopg.types.json.Jsonb({"description": label})))
        # All 8 RLS tables must be forced even if only 3 are used in this smoke test.
        rows = conn.execute("""SELECT relname FROM pg_class
               WHERE relname = ANY(%s) AND relrowsecurity AND relforcerowsecurity""",
               (["users", "sessions", "contracts", "events", "authority_revocations",
                 "artifacts", "jobs", "migration_imports"],)).fetchall()
        if len(rows) != 8:
            raise RuntimeError("Phase21 requires forced RLS on all 8 tables")
    print("PHASE21 seeded two random disposable tenants; app role NOBYPASSRLS", flush=True)


if __name__ == "__main__":
    main()
