"""Minimal status transition logging: no user, tenant, request or DB details."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Callable


class OperationalStatusTracker:
    """Emit only changes in dependency readiness, not one log per request."""

    def __init__(self, emit: Callable[[str], None] = print):
        self._emit = emit
        self._lock = threading.Lock()
        self._previous: bool | None = None

    def observe(self, ready: bool) -> None:
        state = bool(ready)
        with self._lock:
            if state == self._previous:
                return
            self._previous = state
            payload = json.dumps({
                "event": "readiness_transition",
                "state": "ready" if state else "not_ready",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }, separators=(",", ":"))
            self._emit(payload)
