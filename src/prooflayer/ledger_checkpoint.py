"""Optional, fail-closed ledger checkpoint verification.

A signed checkpoint is trusted only when its public key and minimum
event count are supplied independently of the SQLite database.
This module does not create or persist trust anchors.
"""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from .ledger import ZERO_HASH, sha256_json


SCHEMA = "prooflayer-ledger-checkpoint/0.1"


def canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def verify_ledger_checkpoint(
    ledger,
    checkpoint,
    trusted_public_key,
    *,
    minimum_event_count,
):
    """Verify ledger continuity, signed head, and pinned minimum count.

    The trust key and minimum count must not be read from the same
    attacker-writable database as the events.
    """
    rejected = lambda reason: {
        "status": "rejected",
        "reason": reason,
    }

    if (
        type(minimum_event_count) is not int
        or minimum_event_count < 0
    ):
        return rejected("invalid_minimum_count")

    if (
        not isinstance(trusted_public_key, bytes)
        or len(trusted_public_key) != 32
    ):
        return rejected("trusted_key_unavailable")

    if (
        not isinstance(checkpoint, dict)
        or set(checkpoint) != {"body", "signature"}
    ):
        return rejected("checkpoint_missing_or_invalid")

    body = checkpoint["body"]

    if (
        not isinstance(body, dict)
        or set(body) != {"schema", "eventCount", "rootHash"}
        or body["schema"] != SCHEMA
        or type(body["eventCount"]) is not int
        or body["eventCount"] < 0
        or not isinstance(body["rootHash"], str)
        or len(body["rootHash"]) != 64
        or any(c not in "0123456789abcdef" for c in body["rootHash"])
    ):
        return rejected("checkpoint_schema_invalid")

    try:
        signature = base64.b64decode(
            checkpoint["signature"], validate=True
        )
        if len(signature) != 64:
            return rejected("checkpoint_signature_invalid")

        key = Ed25519PublicKey.from_public_bytes(
            trusted_public_key
        )
        key.verify(signature, canonical(body))
    except (
        InvalidSignature, ValueError, TypeError, KeyError,
        UnicodeError, OverflowError
    ):
        return rejected("checkpoint_signature_invalid")

    if body["eventCount"] < minimum_event_count:
        return rejected("checkpoint_rollback")

    try:
        events = ledger.export()
        if not isinstance(events, list):
            return rejected("ledger_unavailable")

        previous = ZERO_HASH

        for expected_sequence, event in enumerate(events, 1):
            if not isinstance(event, dict):
                return rejected("ledger_invalid")

            if (
                type(event.get("sequence")) is not int
                or event["sequence"] != expected_sequence
                or event.get("previousHash") != previous
            ):
                return rejected("ledger_invalid")

            material = {
                k: v for k, v in event.items()
                if k != "hash"
            }
            calculated = sha256_json(material)

            if event.get("hash") != calculated:
                return rejected("ledger_invalid")

            previous = calculated

        if len(events) != body["eventCount"]:
            return rejected("checkpoint_event_count_mismatch")

        if previous != body["rootHash"]:
            return rejected("checkpoint_root_mismatch")

    except Exception:
        return rejected("ledger_unavailable")

    return {
        "status": "verified",
        "eventCount": len(events),
        "rootHash": previous,
        "checkpointSchema": SCHEMA,
    }
