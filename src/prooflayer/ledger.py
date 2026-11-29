from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from threading import RLock
from typing import Any

from .models import iso_now


ZERO_HASH = "0" * 64


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


class EventLedger:
    """Thread-safe in-memory hash chain used by the reference runtime."""

    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []
        self._lock = RLock()

    def append(self, contract_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            event = {
                "sequence": len(self._events) + 1,
                "timestamp": iso_now(),
                "contractId": contract_id,
                "type": event_type,
                "payload": deepcopy(payload),
                "previousHash": self.root_hash,
            }
            event["hash"] = sha256_json(event)
            self._events.append(event)
            return deepcopy(event)

    @property
    def root_hash(self) -> str:
        return self._events[-1]["hash"] if self._events else ZERO_HASH

    def events_for(self, contract_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy([event for event in self._events if event["contractId"] == contract_id])

    def export(self) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy(self._events)

    def verify(self) -> bool:
        with self._lock:
            previous = ZERO_HASH
            for event in self._events:
                if event.get("previousHash") != previous:
                    return False
                material = {key: value for key, value in event.items() if key != "hash"}
                expected = sha256_json(material)
                if event.get("hash") != expected:
                    return False
                previous = expected
            return True

