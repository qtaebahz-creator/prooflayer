"""DISPOSABLE, ephemeral HTTPS proxy smoke fixture; NEVER use for production.

Uses one in-memory demo tenant and no database, tokens, external identities,
production accounts, billing writes or persistent storage. Its only purpose is
checking transport and browser HTTP security boundaries through a real proxy.
"""
from __future__ import annotations

import os
from .foundation.auth import AuthService, InMemoryAuthStore
from .foundation.auth_http import AuthHTTPAPI
from .foundation.http_security import BrowserOriginPolicy
from .foundation.login_throttle import LoginThrottle
from .foundation.tenant import TenantContext
from .foundation_runtime import FoundationHTTPServer

DEMO_TENANT = TenantContext("11111111-1111-4111-8111-111111111111")
DEMO_EMAIL = "phase20@example.test"
DEMO_PASSWORD = "phase20-disposable-only-password"


class DemoDirectory:
    def resolve_active_tenant(self, slug: str):
        return DEMO_TENANT if slug == "phase20-demo" else None


def create_demo_server(host: str = "0.0.0.0", port: int = 8090):
    service = AuthService(InMemoryAuthStore())
    service.register_local_user(DEMO_TENANT, DEMO_EMAIL, DEMO_PASSWORD)
    public_origin = os.getenv("PROOFLAYER_PHASE20_ORIGIN", "https://localhost:18443")
    return FoundationHTTPServer(
        (host, port), AuthHTTPAPI(service, DemoDirectory(), cookie_secure=True),
        origin_policy=BrowserOriginPolicy(public_origin),
        login_throttle=LoginThrottle(limit=5, window_seconds=60),
    )


def main():
    print("DISPOSABLE Phase20 backend: in-memory auth, no database or billing", flush=True)
    create_demo_server().serve_forever()


if __name__ == "__main__":
    main()
