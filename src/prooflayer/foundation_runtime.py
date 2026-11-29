from __future__ import annotations

"""Minimal non-mutating v0.7 foundation health service for Compose."""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .foundation.db import DatabaseConfigurationError, PostgresConfig, PostgresConnectionFactory
from .foundation.auth_http import (
    MAX_REQUEST_BYTES,
    AuthHTTPAPI,
    AuthHTTPResponse,
    auth_http_api_from_environment,
)
from .foundation.browser_ui import browser_login_response
from .foundation.http_security import BrowserOriginPolicy, SecurityConfigurationError
from .foundation.login_throttle import LoginThrottle
from .foundation.operations import OperationalStatusTracker
from .foundation.billing_http import BillingHTTPAPI
from .foundation.contracts_http import ContractsHTTPAPI, PostgresContractCatalog
from .foundation.integrity_http import EventIntegrityHTTPAPI, PostgresEventIntegrityCatalog


def database_probe() -> dict[str, Any]:
    try:
        factory = PostgresConnectionFactory(PostgresConfig.from_environment())
        with factory.session() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
        return {"configured": True, "reachable": True}
    except DatabaseConfigurationError:
        return {"configured": False, "reachable": False}
    except Exception:  # health endpoint must not disclose connection details
        return {"configured": True, "reachable": False}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path in {"/livez", "/readyz"}:
            if path == "/livez":
                self._write_operational_status(200, "alive")
                return
            probe_fn = getattr(self.server, "readiness_probe", database_probe)
            try:
                raw_probe = probe_fn()
            except Exception:
                raw_probe = {}  # Fail closed: do not disclose dependency exceptions.
            ready = bool(raw_probe.get("configured")) and bool(raw_probe.get("reachable"))
            tracker = getattr(self.server, "status_tracker", None)
            if tracker is not None:
                tracker.observe(ready)
            self._write_operational_status(200 if ready else 503, "ready" if ready else "not_ready")
            return
        if path in {"/health", "/ready"}:
            raw_probe = database_probe()
            # Keep the public health contract intentionally small even if the
            # probe implementation later grows diagnostic fields.
            probe = {
                "configured": bool(raw_probe.get("configured")),
                "reachable": bool(raw_probe.get("reachable")),
            }
            body = {
                "service": "prooflayer-v0.7-foundation",
                "version": "0.7.0",
                "database": probe,
                "migrations": "manual-reviewed",
            }
            status = 200 if path == "/health" or probe.get("reachable") else 503
            encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if path in {"/", "/login"}:
            auth_api = getattr(self.server, "auth_api", None)
            self._write_auth_response(
                browser_login_response(
                    signup_enabled=bool(
                        getattr(auth_api, "organization_signup_enabled", False)
                    )
                )
            )
            return
        self._dispatch_auth("GET")

    def _write_operational_status(self, status: int, state: str) -> None:
        # Publicly exposed probe response intentionally has no DB hostname,
        # credentials, exception detail, schema information, or tenant metadata.
        encoded = json.dumps({"status": state}, separators=(",", ":")).encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch_auth("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch_auth("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch_auth("DELETE")

    def _dispatch_auth(self, method: str) -> None:
        policy: BrowserOriginPolicy | None = getattr(self.server, "origin_policy", None)
        if policy is not None and not policy.allows(method, self.headers):
            self._write_json_error(403, "origin_not_allowed")
            self.close_connection = True
            return
        # Before consuming any credential body, reserve a bounded, atomic slot.
        # Direct socket address is deliberately used instead of spoofable
        # X-Forwarded-For. Disabled by default for legacy local test compatibility.
        if method == "POST" and urlsplit(self.path).path == "/v1/auth/login":
            throttle = getattr(self.server, "login_throttle", None)
            if throttle is not None:
                allowed, retry_after = throttle.allow(self.client_address[0])
                if not allowed:
                    self.close_connection = True
                    self._write_auth_response(AuthHTTPResponse(
                        429, b'{"error":"too_many_login_attempts"}',
                        (("Content-Type", "application/json; charset=utf-8"),
                         ("Cache-Control", "no-store"),
                         ("Retry-After", str(retry_after)))))
                    return
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._write_json_error(400, "transfer_encoding_not_supported")
            return
        length_text = self.headers.get("Content-Length", "0")
        try:
            length = int(length_text)
        except (TypeError, ValueError):
            self._write_json_error(400, "invalid_content_length")
            return
        if length < 0:
            self._write_json_error(400, "invalid_content_length")
            return
        if length > MAX_REQUEST_BYTES:
            self._write_json_error(413, "request_too_large")
            return
        body = self.rfile.read(length) if length else b""
        auth_api: AuthHTTPAPI | None = getattr(self.server, "auth_api", None)
        if auth_api is None:
            response = AuthHTTPResponse(503, b'{"error":"authentication_service_unavailable"}')
        elif urlsplit(self.path).path in {"/v1/contracts", "/v1/contracts/detail"}:
            contracts_api: ContractsHTTPAPI | None = getattr(self.server, "contracts_api", None)
            if contracts_api is None:
                response = AuthHTTPResponse(503, b'{"error":"contract_list_unavailable"}')
            else:
                response = contracts_api.dispatch(method, self.path, self.headers)
        elif urlsplit(self.path).path in {
            "/v1/events/integrity",
            "/v1/events/integrity/report",
            "/v1/events/integrity/report/verify",
        }:
            integrity_api: EventIntegrityHTTPAPI | None = getattr(
                self.server, "integrity_api", None
            )
            if integrity_api is None:
                response = AuthHTTPResponse(503, b'{"error":"event_integrity_unavailable"}')
            else:
                response = integrity_api.dispatch(method, self.path, self.headers, body)
        elif urlsplit(self.path).path in {
            "/v1/billing/plans",
            "/v1/billing/subscription",
            "/v1/billing/subscription/cancel",
            "/v1/billing/subscription/expire",
            "/v1/billing/subscription/past-due",
            "/v1/billing/subscription/renew",
        }:
            billing_api: BillingHTTPAPI | None = getattr(self.server, "billing_api", None)
            if billing_api is None:
                response = AuthHTTPResponse(503, b'{"error":"billing_catalog_unavailable"}')
            else:
                response = billing_api.dispatch(method, self.path, self.headers, body)
        else:
            response = auth_api.dispatch(method, self.path, self.headers, body)
        self._write_auth_response(response)

    def _write_json_error(self, status: int, code: str) -> None:
        body = json.dumps({"error": code}).encode("utf-8")
        self._write_auth_response(
            AuthHTTPResponse(
                status,
                body,
                (
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ),
            )
        )

    def _write_auth_response(self, response: AuthHTTPResponse) -> None:
        try:
            self.send_response(response.status)
            for name, value in response.headers:
                self.send_header(name, value)
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if getattr(self.server, "origin_policy", None) is not None and self.server.origin_policy.public_origin.startswith("https://"):
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if response.body:
                self.wfile.write(response.body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # A client can cancel while password verification is still running.
            # Treat that as a closed request, not an unhandled server exception.
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        return


class FoundationHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        auth_api: AuthHTTPAPI,
        contracts_api: ContractsHTTPAPI | None = None,
        integrity_api: EventIntegrityHTTPAPI | None = None,
        billing_api: BillingHTTPAPI | None = None,
        origin_policy: BrowserOriginPolicy | None = None,
        login_throttle: LoginThrottle | None = None,
        readiness_probe=None,
        status_tracker: OperationalStatusTracker | None = None,
    ) -> None:
        self.readiness_probe = readiness_probe or database_probe
        self.status_tracker = status_tracker
        self.auth_api = auth_api
        self.contracts_api = contracts_api
        self.integrity_api = integrity_api
        self.billing_api = billing_api
        self.origin_policy = origin_policy
        self.login_throttle = login_throttle
        super().__init__(server_address, Handler)


def main() -> None:
    host = os.environ.get("PROOFLAYER_FOUNDATION_HOST", "0.0.0.0")
    port = int(os.environ.get("PROOFLAYER_FOUNDATION_PORT", "8090"))
    # Optional persistence modules are intentionally resolved at service startup.
    # Recovery code fails closed if any required module is still unavailable.
    from .foundation.contracts_http import ContractsHTTPAPI, PostgresContractCatalog
    from .foundation.integrity_http import EventIntegrityHTTPAPI, PostgresEventIntegrityCatalog
    from .foundation.billing import PostgresSubscriptionCatalog
    from .foundation.billing_persistence import PostgresSubscriptionLifecycleStore
    connection_factory = PostgresConnectionFactory(PostgresConfig.from_environment())
    auth_api = auth_http_api_from_environment(connection_factory=connection_factory)
    contracts_api = ContractsHTTPAPI(
        auth_api, PostgresContractCatalog(connection_factory)
    )
    integrity_api = EventIntegrityHTTPAPI(
        auth_api, PostgresEventIntegrityCatalog(connection_factory)
    )
    billing_api = BillingHTTPAPI(
        auth_api,
        PostgresSubscriptionCatalog(connection_factory),
        PostgresSubscriptionLifecycleStore(connection_factory),
    )
    # For externally reachable deployments, a verified TLS reverse proxy and a
    # fixed external origin are prerequisites. Never trust client-sent X-Forwarded
    # headers to determine the public origin.
    public_origin = os.environ.get("PROOFLAYER_PUBLIC_ORIGIN")
    if host not in ("127.0.0.1", "localhost", "::1") and not public_origin:
        raise SecurityConfigurationError("non-loopback HTTP requires PROOFLAYER_PUBLIC_ORIGIN and trusted TLS proxy")
    origin_policy = BrowserOriginPolicy(public_origin) if public_origin else None
    server = FoundationHTTPServer(
        (host, port), auth_api, contracts_api, integrity_api, billing_api,
        origin_policy=origin_policy,
        login_throttle=LoginThrottle() if os.environ.get("PROOFLAYER_LOGIN_THROTTLE") == "1" else None,
    )
    print(f"ProofLayer v0.7 Foundation listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
