from __future__ import annotations

"""Opt-in reverse-proxy origin boundary for browser write operations.

This is an *origin/CSRF* guard, NOT TLS termination, a rate limiter, or a
replacement for authentication/authorization. It must run at the HTTP edge.
"""

from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlsplit


class SecurityConfigurationError(ValueError):
    pass


@dataclass(frozen=True)
class BrowserOriginPolicy:
    public_origin: str

    def __post_init__(self) -> None:
        # Exact ASCII origin comparison: no paths, credentials, query, fragments,
        # wildcard hosts or implicit trust in reverse-proxy request headers.
        value = self.public_origin
        if not value or value != value.strip() or any(c in value for c in '\r\n\t'):
            raise SecurityConfigurationError('invalid public origin')
        try:
            parsed = urlsplit(value)
            port = parsed.port  # validates port range / syntax
        except ValueError as exc:
            raise SecurityConfigurationError('invalid public origin') from exc
        if parsed.scheme not in ('https', 'http') or not parsed.hostname:
            raise SecurityConfigurationError('origin must have a scheme and host')
        if parsed.username is not None or parsed.password is not None:
            raise SecurityConfigurationError('origin must not contain credentials')
        if parsed.path or parsed.query or parsed.fragment or value.endswith('/'):
            raise SecurityConfigurationError('origin must not contain URL path or suffix')
        if parsed.hostname.startswith('*.'):
            raise SecurityConfigurationError('wildcard host not allowed')
        if parsed.scheme == 'http' and parsed.hostname not in ('localhost', '127.0.0.1', '::1'):
            raise SecurityConfigurationError('HTTPS required for non-local origin')
        if port is not None and not (1 <= port <= 65535):
            raise SecurityConfigurationError('invalid port')
        # Canonical form is intentional: don't allow encoded domains or confusing
        # scheme/hostname variations to weaken string equality checks.
        canonical = f'{parsed.scheme}://{parsed.netloc.lower()}'
        if value != canonical:
            raise SecurityConfigurationError('origin must be canonical lowercase')

    def allows(self, method: str, headers: Mapping[str, str]) -> bool:
        if method.upper() in ('GET', 'HEAD', 'OPTIONS'):
            return True
        # Header lookup must work with normal HTTP headers and case-insensitive
        # mappings, without accepting two contradictory header representations.
        def get_header(name: str) -> str | None:
            values = [v for k, v in headers.items() if k.lower() == name.lower()]
            return values[0] if len(values) == 1 else None
        origin = get_header('Origin')
        if origin != self.public_origin:
            return False  # missing, null, multiple or foreign origin
        site = get_header('Sec-Fetch-Site')
        if site is not None and site not in ('same-origin', 'none'):
            return False
        return True
