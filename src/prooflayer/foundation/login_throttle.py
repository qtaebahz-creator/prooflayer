from __future__ import annotations

"""Bounded, thread-safe, in-memory login-attempt throttle for staging.

The key must be the direct peer IP, *never* untrusted forwarded headers.
This is per-process protection only; production requires a shared durable limiter
at the trusted edge, with audited handling of multi-proxy networks.
"""

from collections import deque
from threading import Lock
from time import monotonic
from collections.abc import Callable


class LoginThrottle:
    def __init__(self, *, limit: int = 5, window_seconds: int = 60,
                 max_clients: int = 10000, clock: Callable[[], float] = monotonic):
        if limit <= 0 or window_seconds <= 0 or max_clients <= 0:
            raise ValueError('throttle parameters must be positive')
        self.limit, self.window_seconds, self.max_clients = limit, window_seconds, max_clients
        self._clock = clock
        self._lock = Lock()
        self._attempts: dict[str, deque[float]] = {}

    def allow(self, peer: str) -> tuple[bool, int]:
        """Reserve one attempt atomically; return (allowed, retry_after_seconds)."""
        from math import ceil
        now = self._clock()
        with self._lock:
            if peer not in self._attempts and len(self._attempts) >= self.max_clients:
                expired = [key for key, stamps in self._attempts.items()
                           if not stamps or now - stamps[-1] >= self.window_seconds]
                for key in expired:
                    del self._attempts[key]
                if len(self._attempts) >= self.max_clients:
                    return False, self.window_seconds
            stamps = self._attempts.setdefault(peer, deque())
            while stamps and now - stamps[0] >= self.window_seconds:
                stamps.popleft()
            if len(stamps) >= self.limit:
                return False, max(1, ceil(self.window_seconds - (now - stamps[0])))
            stamps.append(now)
            return True, 0
