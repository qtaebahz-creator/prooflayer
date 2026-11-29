"""Phase21 EXCLUSIVELY disposable PostgreSQL auth over HTTPS. No billing writes."""
from __future__ import annotations

import os
from .foundation.auth_http import AuthHTTPAPI
from .foundation.contracts_http import ContractsHTTPAPI, PostgresContractCatalog
from .foundation.db import PostgresConfig, PostgresConnectionFactory
from .foundation.http_security import BrowserOriginPolicy
from .foundation.login_throttle import LoginThrottle
from .foundation.operations import OperationalStatusTracker
from .foundation.postgres_auth import PostgresAuthService, PostgresTenantDirectory
from .foundation_runtime import FoundationHTTPServer


def create_server(host: str = "0.0.0.0", port: int = 8090):
    config = PostgresConfig.from_environment()
    if "prooflayer_phase21_disposable" not in config.dsn:
        raise RuntimeError("Phase21 refuses non-disposable database target")
    factory = PostgresConnectionFactory(config)
    auth = AuthHTTPAPI(PostgresAuthService(factory), PostgresTenantDirectory(factory), cookie_secure=True)
    return FoundationHTTPServer(
        (host, port), auth,
        ContractsHTTPAPI(auth, PostgresContractCatalog(factory)),
        origin_policy=BrowserOriginPolicy(os.environ.get("PROOFLAYER_P21_ORIGIN", "https://localhost:18443")),
        login_throttle=LoginThrottle(limit=12, window_seconds=60),
        status_tracker=OperationalStatusTracker(lambda message: print(message, flush=True)),
    )


def main():
    print("DISPOSABLE Phase21: PostgreSQL-backed auth through HTTPS; billing disabled", flush=True)
    create_server().serve_forever()


if __name__ == "__main__":
    main()
