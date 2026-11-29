#!/usr/bin/env python3
"""Run the foundation integration suite on a newly created PostgreSQL fixture."""
from __future__ import annotations

import argparse
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

ADMIN = "phase16_admin"
DATABASE = "prooflayer_disposable_phase16"


def command(args, *, env=None, timeout=120, capture=True):
    return subprocess.run(args, env=env, timeout=timeout, check=True,
                          capture_output=capture, text=True)


def clean_environment():
    # libpq must not inherit an external service, host address or TLS policy.
    return {key: value for key, value in os.environ.items() if not key.upper().startswith("PG")}


@contextmanager
def native_cluster(bin_dir, directory, password):
    def binary(name):
        return str(bin_dir / (name + (".exe" if os.name == "nt" else "")))

    env = clean_environment()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    data = directory / "data"
    secret = directory / "bootstrap-password"
    secret.write_text(password + "\n", encoding="ascii")
    secret.chmod(0o600)
    try:
        command([binary("initdb"), "-D", str(data), "-U", ADMIN,
                 "-A", "scram-sha-256", "--pwfile", str(secret),
                 "--no-locale", "--encoding=UTF8"], env=env)
    finally:
        secret.unlink()
    config = data / "postgresql.conf"
    with config.open("a", encoding="ascii") as stream:
        stream.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\n"
                     "unix_socket_directories = ''\nlog_statement = 'none'\n")
    ctl = [binary("pg_ctl"), "-D", str(data), "-w", "-t", "30"]
    try:
        command([*ctl, "-l", str(directory / "postgres.log"), "start"], env=env)
        env["PGPASSWORD"] = password

        def client(name, args):
            return command([binary(name), "-h", "127.0.0.1", "-p", str(port),
                            "-U", ADMIN, *args], env=env)

        yield port, client, str(directory / "foundation.dump")
    finally:
        if (data / "postmaster.pid").exists():
            command([*ctl, "-m", "fast", "stop"], env=env)


@contextmanager
def docker_cluster(password):
    name = "prooflayer-phase16-" + uuid4().hex
    env = clean_environment()
    env.update(POSTGRES_PASSWORD=password, PGPASSWORD=password)
    context = command(["docker", "context", "show"], env=env).stdout.strip()
    endpoint = command(["docker", "context", "inspect", "--format",
                        "{{.Endpoints.docker.Host}}", context], env=env).stdout.strip()
    if not env.get("DOCKER_CONTEXT"):
        endpoint = env.get("DOCKER_HOST") or endpoint
    if not endpoint.startswith(("unix:///", "npipe:////./pipe/")):
        raise RuntimeError("Phase 16 Docker fixture requires a local Docker engine")
    try:
        command(["docker", "run", "--detach", "--rm", "--name", name,
                 "--publish", "127.0.0.1::5432", "--env", "POSTGRES_PASSWORD",
                 "--env", f"POSTGRES_USER={ADMIN}", "postgres:16"], env=env, timeout=300)
        output = command(["docker", "port", name, "5432/tcp"]).stdout.strip()
        host, _, port_text = output.rpartition(":")
        if host != "127.0.0.1":
            raise RuntimeError("Unexpected Docker port binding")
        port = int(port_text)

        def client(tool, args):
            return command(["docker", "exec", "--env", "PGPASSWORD", name, tool,
                            "-h", "127.0.0.1", "-U", ADMIN, *args], env=env)

        yield port, client, "/tmp/prooflayer-phase16.dump"
    finally:
        exists = subprocess.run(["docker", "container", "inspect", name], env=env,
                                timeout=15, capture_output=True, check=False)
        if exists.returncode == 0:
            command(["docker", "stop", "--time", "10", name], env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--docker", action="store_true", help="Create a fresh postgres:16 container")
    mode.add_argument("--bin", type=Path, help="Directory with PostgreSQL 16 client/server executables")
    args = parser.parse_args()
    try:
        import psycopg
    except ImportError:
        parser.error("Install the project's postgres extra before running Phase 16")
    from phase16_postgres_cases import FoundationPostgresTests, create_fixture

    for name in list(os.environ):
        if name.upper().startswith("PG"):
            del os.environ[name]

    password = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="prooflayer-phase16-") as tmp:
        cluster = docker_cluster(password) if args.docker else native_cluster(
            args.bin.resolve(), Path(tmp), password)
        with cluster as (port, client, backup):
            connect = dict(host="127.0.0.1", hostaddr="127.0.0.1", port=port,
                           user=ADMIN, password=password, dbname="postgres",
                           connect_timeout=3, sslmode="disable",
                           options="-c statement_timeout=8000")
            deadline = time.monotonic() + 60
            while True:
                try:
                    admin = psycopg.connect(**connect, autocommit=True)
                    break
                except psycopg.OperationalError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("New PostgreSQL fixture did not become reachable") from None
                    time.sleep(0.5)
            with admin:
                if not 160000 <= admin.info.server_version < 170000:
                    raise RuntimeError("Phase 16 requires PostgreSQL 16")
                print(f"PostgreSQL server_version_num={admin.info.server_version}", flush=True)
                admin.execute(f"CREATE DATABASE {DATABASE}")
                admin.execute(f"CREATE DATABASE {DATABASE}_restore")
            connect["dbname"] = DATABASE
            FoundationPostgresTests.fixture = create_fixture(connect, client, backup)
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(FoundationPostgresTests)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        # Never include command lines, connection strings or fixture secrets.
        print(f"Phase 16 fixture setup/cleanup failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(2)
