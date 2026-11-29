"""Live tests for the 0001 schema. Only the Phase 16 launcher supplies a fixture."""
from __future__ import annotations

import hashlib
import http.client
import json
import secrets
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from multiprocessing import get_context
from pathlib import Path
from queue import Queue
from threading import Thread
from types import SimpleNamespace
from uuid import uuid4

from psycopg import connect, errors, sql
from psycopg.conninfo import make_conninfo

from prooflayer.foundation.auth import AuthenticationError, hash_password
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.contracts_http import ContractsHTTPAPI, PostgresContractCatalog
from prooflayer.foundation.db import PostgresConfig, PostgresConnectionFactory, set_transaction_tenant
from prooflayer.foundation.integrity_http import (
    EventIntegrityHTTPAPI, PostgresEventIntegrityCatalog, verify_chain,
)
from prooflayer.foundation.postgres_auth import PostgresAuthService, PostgresTenantDirectory
from prooflayer.foundation.repositories import ContractRepository, EventRepository
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation_runtime import FoundationHTTPServer

APP = "phase16_app"
EMAIL = "owner@phase16.example"
TABLES = ("users", "sessions", "contracts", "events", "authority_revocations",
          "artifacts", "jobs", "migration_imports")
ROOT = Path(__file__).resolve().parents[1]


def create_fixture(admin, client, backup):
    app_password = secrets.token_urlsafe(32)
    app = dict(admin, user=APP, password=app_password,
               options="-c statement_timeout=8000 -c timezone=Asia/Kuala_Lumpur")
    factory = PostgresConnectionFactory(PostgresConfig(make_conninfo(**app)))
    tenants = {label: TenantContext.from_uuid(uuid4()) for label in ("a", "b")}
    passwords = {label: secrets.token_urlsafe(20) for label in tenants}
    users = {label: uuid4() for label in tenants}
    with connect(**admin) as conn:
        conn.execute((ROOT / "migrations/0001_foundation.sql").read_text(encoding="utf-8"))
        conn.execute(sql.SQL("CREATE ROLE phase16_app LOGIN NOSUPERUSER NOBYPASSRLS "
                             "NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}")
                     .format(sql.Literal(app_password)))
        conn.execute("""
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            GRANT USAGE ON SCHEMA public TO phase16_app;
            GRANT SELECT (id, slug, status) ON tenants TO phase16_app;
            GRANT SELECT ON users, sessions, contracts, events, authority_revocations,
                artifacts, jobs, migration_imports TO phase16_app;
            GRANT INSERT ON sessions, contracts, events TO phase16_app;
            GRANT UPDATE (revoked_at) ON sessions TO phase16_app;
            GRANT UPDATE (snapshot_json, updated_at, version) ON contracts TO phase16_app;
        """)
        for label, tenant in tenants.items():
            tenant_id = tenant.tenant_id
            conn.execute("INSERT INTO tenants (id, slug, display_name) VALUES (%s, %s, %s)",
                         (tenant_id, label, f"Fixture {label.upper()}"))
            conn.execute("""INSERT INTO users (id, tenant_id, email, display_name, role, password_hash)
                            VALUES (%s, %s, %s, %s, 'owner', %s)""",
                         (users[label], tenant_id, EMAIL, label, hash_password(passwords[label])))
            for statement, values in (
                ("INSERT INTO authority_revocations VALUES (%s, %s, now(), 'fixture', 'test', false)",
                 (tenant_id, f"only-{label}")),
                ("""INSERT INTO artifacts (object_id, tenant_id, object_key, storage_backend,
                    content_type, size_bytes, checksum_sha256)
                    VALUES (%s, %s, 'fixture', 'local', 'text/plain', 0, %s)""",
                 (uuid4(), tenant_id, "0" * 64)),
                ("INSERT INTO jobs (job_id, tenant_id, job_type, payload_json) VALUES (%s,%s,'test','{}')",
                 (uuid4(), tenant_id)),
                ("""INSERT INTO migration_imports (import_id, tenant_id, source_fingerprint,
                    source_format, status, counts_json) VALUES (%s,%s,%s,'fixture','planned','{}')""",
                 (uuid4(), tenant_id, "0" * 64)),
            ):
                conn.execute(statement, values)
            ContractRepository(conn, tenant).save_snapshot(f"only-{label}", {"description": label})
            EventRepository(conn, tenant).append(f"only-{label}", "fixture", {"label": label})
    return SimpleNamespace(admin=admin, app=app, factory=factory, tenants=tenants, users=users,
                           passwords=passwords, client=client, backup=backup)


@contextmanager
def http_server(factory):
    auth = AuthHTTPAPI(PostgresAuthService(factory), PostgresTenantDirectory(factory))
    with FoundationHTTPServer(
        ("127.0.0.1", 0), auth, ContractsHTTPAPI(auth, PostgresContractCatalog(factory)),
        EventIntegrityHTTPAPI(auth, PostgresEventIntegrityCatalog(factory)),
    ) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def _serve_in_process(dsn, ready, stop):
    with ready, http_server(PostgresConnectionFactory(PostgresConfig(dsn))) as port:
        ready.send(port)
        stop.wait()


@contextmanager
def http_process(app):
    context = get_context("spawn")
    reader, writer = context.Pipe(duplex=False)
    stop = context.Event()
    process = context.Process(target=_serve_in_process, args=(make_conninfo(**app), writer, stop))
    with reader, writer:
        process.start()
        writer.close()
        try:
            if not reader.poll(15):
                raise RuntimeError("Fixture HTTP process did not start")
            yield reader.recv()
        finally:
            stop.set()
            process.join(10)
            if process.is_alive():
                process.terminate()
                process.join()
                raise RuntimeError("Fixture HTTP process did not stop")
            if process.exitcode:
                raise RuntimeError("Fixture HTTP process failed")


def request(port, method, path, *, cookie=None, payload=None):
    headers = {}
    if cookie is not None:
        headers["Cookie"] = cookie
    if payload is not None:
        headers["Content-Type"] = "application/json"
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    try:
        client.request(method, path, None if payload is None else json.dumps(payload), headers)
        response = client.getresponse()
        body = response.read()
        return response.status, json.loads(body) if body else {}, response.getheader("Set-Cookie")
    finally:
        client.close()


class FoundationPostgresTests(unittest.TestCase):
    def setUp(self):
        self.db = self.fixture
        self.a, self.b = self.db.tenants["a"], self.db.tenants["b"]
        self.auth = PostgresAuthService(self.db.factory)

    def login(self, label, port, **overrides):
        payload = {"tenant_slug": label, "email": EMAIL, "password": self.db.passwords[label]}
        return request(port, "POST", "/v1/auth/login", payload=payload | overrides)

    def test_schema_and_unprivileged_role(self):
        with self.db.factory.session() as conn:
            schema = conn.execute("""SELECT relname, relrowsecurity, relforcerowsecurity
                                     FROM pg_class WHERE relnamespace = 'public'::regnamespace
                                     AND relkind = 'r'""").fetchall()
            self.assertEqual({name: (enabled, forced) for name, enabled, forced in schema},
                             {"tenants": (False, False), **dict.fromkeys(TABLES, (True, True))})
            self.assertEqual(conn.execute("""SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb,
                                             rolreplication FROM pg_roles
                                             WHERE rolname = current_user""").fetchone(), (False,) * 5)
            self.assertFalse(conn.execute("""SELECT pg_has_role(current_user, relowner, 'MEMBER')
                                             FROM pg_class WHERE oid = 'contracts'::regclass""")
                             .fetchone()[0])
        with self.assertRaises(errors.InsufficientPrivilege), self.db.factory.session() as conn:
            conn.execute("UPDATE tenants SET status = 'suspended'")
        with self.assertRaises(errors.InsufficientPrivilege), self.db.factory.session(self.a) as conn:
            conn.execute("UPDATE events SET event_type = 'tampered'")

    def test_rls_on_all_eight_tables_and_connection_reuse(self):
        for label, tenant in self.db.tenants.items():
            self.auth.authenticate(tenant, EMAIL, self.db.passwords[label])
        with connect(**self.db.app, autocommit=True) as conn:
            for tenant, other in ((self.a, self.b), (self.b, self.a)):
                with conn.transaction():
                    set_transaction_tenant(conn, tenant)
                    for table in TABLES:
                        with self.subTest(tenant=tenant.tenant_id, table=table):
                            query = sql.SQL("SELECT DISTINCT tenant_id FROM {}").format(sql.Identifier(table))
                            rows = conn.execute(query).fetchall()
                            self.assertEqual([str(row[0]) for row in rows], [tenant.tenant_id])
                            self.assertEqual(conn.execute(query + sql.SQL(" WHERE tenant_id = %s"),
                                                          (other.tenant_id,)).fetchall(), [])
                for table in TABLES:
                    query = sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
                    self.assertEqual(conn.execute(query).fetchone(), (0,))

    def test_cross_tenant_writes_are_refused(self):
        for active, target in ((self.a, self.b), (self.b, self.a)):
            with self.db.factory.session(active) as conn:
                updated = conn.execute("UPDATE contracts SET version = 2 WHERE tenant_id = %s",
                                       (target.tenant_id,))
                self.assertEqual(updated.rowcount, 0)
            with self.assertRaises(errors.InsufficientPrivilege), self.db.factory.session(active) as conn:
                ContractRepository(conn, target).save_snapshot("forbidden", {})
            with self.assertRaises(errors.ForeignKeyViolation), self.db.factory.session(active) as conn:
                conn.execute("""INSERT INTO sessions (id, tenant_id, user_id, token_hash, expires_at)
                                VALUES (%s, %s, %s, %s, now())""",
                             (uuid4(), active.tenant_id,
                              self.db.users["b" if active == self.a else "a"], "1" * 64))

    def test_http_login_cookie_tenant_isolation_and_logout(self):
        with http_server(self.db.factory) as port:
            for label, other in (("a", "b"), ("b", "a")):
                with self.subTest(tenant=label):
                    tenant = self.db.tenants[label]
                    self.assertEqual(self.login(label, port, password=self.db.passwords[other])[0], 401)
                    status, body, set_cookie = self.login(label, port, email=EMAIL.upper())
                    self.assertEqual(status, 200)
                    self.assertEqual(body["user"]["tenant_id"], tenant.tenant_id)
                    self.assertEqual(set_cookie.split("; ")[1:], ["Path=/", "HttpOnly", "SameSite=Strict", "Secure"])
                    cookie = set_cookie.split(";", 1)[0]
                    token = cookie.split(".", 1)[1]
                    swapped = cookie.replace(tenant.tenant_id, self.db.tenants[other].tenant_id)
                    self.assertEqual(request(port, "GET", "/v1/auth/me", cookie=swapped)[0], 401)
                    self.assertEqual(request(port, "GET", "/v1/auth/me", cookie=cookie)[0], 200)
                    with self.db.factory.session(tenant) as conn:
                        digest = hashlib.sha256(token.encode()).hexdigest()
                        self.assertEqual(conn.execute("SELECT token_hash FROM sessions WHERE token_hash = %s",
                                                      (digest,)).fetchone(), (digest,))
                    _, listing, _ = request(port, "GET", "/v1/contracts", cookie=cookie)
                    self.assertEqual([c["contractId"] for c in listing["contracts"]], [f"only-{label}"])
                    self.assertEqual(request(port, "GET", f"/v1/contracts/detail?contract_id=only-{other}",
                                             cookie=cookie)[0], 404)
                    status, detail, _ = request(port, "GET", f"/v1/contracts/detail?contract_id=only-{label}",
                                                 cookie=cookie)
                    self.assertEqual(status, 200)
                    self.assertEqual(detail["events"][0]["payload"], {"label": label})
                    self.assertEqual(request(port, "GET", "/v1/events/integrity", cookie=cookie)[1]["status"],
                                     "verified")
                    self.assertEqual(request(port, "POST", "/v1/billing/subscription/renew",
                                             cookie=cookie)[0], 503)
                    self.assertEqual(request(port, "POST", "/v1/auth/logout", cookie=swapped)[0], 401)
                    status, _, cleared = request(port, "POST", "/v1/auth/logout", cookie=cookie)
                    self.assertEqual(status, 204)
                    self.assertIn("Max-Age=0", cleared)
                    self.assertEqual(request(port, "GET", "/v1/auth/me", cookie=cookie)[0], 401)

    def test_session_survives_service_restart_and_can_expire(self):
        with http_process(self.db.app) as port:
            status, _, set_cookie = self.login("a", port)
            self.assertEqual(status, 200)
            cookie = set_cookie.split(";", 1)[0]
        with http_process(self.db.app) as port:
            self.assertEqual(request(port, "GET", "/v1/auth/me", cookie=cookie)[0], 200)
            digest = hashlib.sha256(cookie.split(".", 1)[1].encode()).hexdigest()
            with connect(**self.db.admin) as conn:
                conn.execute("""UPDATE sessions SET expires_at = now() - interval '1 second'
                                WHERE token_hash = %s""", (digest,))
            self.assertEqual(request(port, "GET", "/v1/auth/me", cookie=cookie)[0], 401)

    def test_disabled_user_suspended_tenant_and_invalid_text(self):
        issued = self.auth.authenticate(self.a, EMAIL, self.db.passwords["a"])
        with http_server(self.db.factory) as port:
            self.assertEqual(self.login("a", port, tenant_slug="a\x00")[0], 401)
            self.assertEqual(self.login("a", port, email="a\ud800")[0], 401)
            self.assertEqual(request(port, "GET", "/v1/auth/me",
                                     cookie=f"prooflayer_session={self.a.tenant_id}.é")[0], 401)
        for table, status, original_id in (("users", "disabled", self.db.users["a"]),
                                           ("tenants", "suspended", self.a.tenant_id)):
            statement = sql.SQL("UPDATE {} SET status = %s WHERE id = %s").format(sql.Identifier(table))
            try:
                with connect(**self.db.admin) as conn:
                    conn.execute(statement, (status, original_id))
                with self.assertRaises(AuthenticationError):
                    self.auth.authenticate(self.a, EMAIL, self.db.passwords["a"])
                with self.assertRaises(AuthenticationError):
                    self.auth.authenticate_session(self.a, issued.token)
            finally:
                with connect(**self.db.admin) as conn:
                    conn.execute(statement, ("active", original_id))

    def test_contract_and_event_commit_or_roll_back_together_and_scope_clears(self):
        with connect(**self.db.app, autocommit=True) as conn:
            with self.assertRaises(errors.ForeignKeyViolation), conn.transaction():
                set_transaction_tenant(conn, self.a)
                ContractRepository(conn, self.a).save_snapshot("rolled-back", {})
                EventRepository(conn, self.a).append("missing-contract", "test", {})
            self.assertEqual(conn.execute("SELECT prooflayer_current_tenant_id()").fetchone(), (None,))
        with self.db.factory.session(self.a) as conn:
            self.assertIsNone(ContractRepository(conn, self.a).get_snapshot("rolled-back"))
            self.assertEqual(EventRepository(conn, self.a).events_for("missing-contract"), [])
            ContractRepository(conn, self.a).save_snapshot("only-a", {"description": "a"})
            committed = EventRepository(conn, self.a).append("only-a", "committed", {})
        with self.db.factory.session(self.a) as conn:
            version = conn.execute("SELECT version FROM contracts WHERE contract_id = 'only-a'").fetchone()
            self.assertEqual(version, (2,))
            events = EventRepository(conn, self.a).events_for("only-a")
            self.assertEqual(events[-1]["hash"], committed["hash"])

    def test_concurrent_writers_preserve_empty_and_existing_chain(self):
        tenant = TenantContext.from_uuid(uuid4())
        with connect(**self.db.admin) as conn:
            conn.execute("INSERT INTO tenants (id, slug, display_name) VALUES (%s,%s,'Concurrent')",
                         (tenant.tenant_id, tenant.tenant_id))
        with self.db.factory.session(tenant) as conn:
            ContractRepository(conn, tenant).save_snapshot("concurrent", {})

        for expected in (1, 3):
            backend = Queue()

            def append_second():
                with self.db.factory.session(tenant) as conn:
                    backend.put(conn.info.backend_pid)
                    return EventRepository(conn, tenant).append("concurrent", "second", {})

            with ThreadPoolExecutor(max_workers=1) as pool:
                with self.db.factory.session(tenant) as conn:
                    first = EventRepository(conn, tenant).append("concurrent", "first", {})
                    second_result = pool.submit(append_second)
                    pid = backend.get(timeout=5)
                    deadline = time.monotonic() + 4
                    while conn.info.backend_pid not in conn.execute(
                            "SELECT pg_blocking_pids(%s)", (pid,)).fetchone()[0]:
                        if time.monotonic() >= deadline:
                            self.fail("Second PostgreSQL writer did not wait on the first")
                        time.sleep(0.02)
                second = second_result.result(timeout=10)
            self.assertEqual((first["sequence"], second["sequence"]), (expected, expected + 1))
            self.assertEqual(second["previousHash"], first["hash"])
        events, beyond = PostgresEventIntegrityCatalog(self.db.factory).fetch_chain(tenant, 10)
        self.assertEqual(len(events), 4)
        self.assertEqual(verify_chain(events, beyond)["status"], "verified")

    def test_disposable_backup_restore_preserves_session_rls_and_chain(self):
        issued = self.auth.authenticate(self.b, EMAIL, self.db.passwords["b"])
        database = self.db.admin["dbname"]
        self.db.client("pg_dump", ["--format=custom", "--file", self.db.backup, database])
        self.db.client("pg_restore", ["--exit-on-error", "--single-transaction",
                                      "--dbname", database + "_restore", self.db.backup])
        restored = PostgresConnectionFactory(PostgresConfig(
            make_conninfo(**(self.db.app | {"dbname": database + "_restore"}))))
        self.assertEqual(PostgresAuthService(restored).authenticate_session(self.b, issued.token),
                         issued.principal)
        with restored.session(self.b) as conn:
            self.assertEqual(conn.execute("SELECT contract_id FROM contracts").fetchall(), [("only-b",)])
        with restored.session() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM contracts").fetchone(), (0,))
        events, beyond = PostgresEventIntegrityCatalog(restored).fetch_chain(self.b, 10)
        self.assertEqual(len(events), 1)
        self.assertFalse(beyond)
        self.assertEqual(verify_chain(events, beyond)["status"], "verified")
