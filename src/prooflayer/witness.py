"""Phase 221 / control C03 — external witness against ledger rollback.

The hash chain in the event ledger detects edits in the middle of the chain,
but not the removal of the newest events (finding F3): a truncated chain is
still a valid chain.  The witness closes that gap.

After every ledger append a small Ed25519-signed *receipt* is appended to a
witness log that lives outside the database:

    {"schema", "witnessSequence", "eventCount", "rootHash",
     "previousReceiptHash", "issuedAt"}

The database is then checked against the newest receipt:

* fewer events than the receipt            -> ``ledger_rollback``
* event N's hash differs from ``rootHash`` -> ``witness_root_mismatch``
* more events than the receipt             -> accepted (crash between the two
  writes); reported as ``lagEvents``

Fail-closed: if a receipt cannot be written, the witness becomes *degraded*
and no further event is accepted until a re-check of the database against the
last good receipt succeeds and a fresh receipt is written.

Limitation (documented, not hidden): a witness directory on the same machine
does not protect against an attacker who controls that machine, because the
witness log can be rolled back too.  The pinned ``minimum_event_count`` and a
witness on another disk or host (``WitnessStore`` is the extension point)
are what make C03 hold in a real deployment.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .ledger import ZERO_HASH, sha256_json


RECEIPT_SCHEMA = "prooflayer-witness-receipt/0.1"
PUBLIC_KEY_SCHEMA = "prooflayer-witness-public-key/0.1"
WITNESS_LOG_FILENAME = "witness.jsonl"
_BODY_KEYS = {
    "schema",
    "witnessSequence",
    "eventCount",
    "rootHash",
    "previousReceiptHash",
    "issuedAt",
}


class WitnessError(RuntimeError):
    """Raised when the witness rejects the ledger or cannot record a receipt."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        message = f"witness rejected: {reason}"
        if detail:
            message += f" ({detail})"
        super().__init__(message)


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def receipt_hash(receipt: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(receipt)).hexdigest()


# --------------------------------------------------------------------------- keys


def public_key_fingerprint(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def generate_witness_key(private_key_path: str | Path, public_key_path: str | Path) -> dict[str, Any]:
    """Create a dedicated witness key pair (separate from the receipt signing key)."""
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_key_path).expanduser()
    if private_path.exists() or public_path.exists():
        raise FileExistsError("witness key files already exist; refusing to overwrite")
    key = Ed25519PrivateKey.generate()
    raw_public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(private_path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(pem)
    document = {
        "schema": PUBLIC_KEY_SCHEMA,
        "algorithm": "Ed25519",
        "publicKey": base64.b64encode(raw_public).decode("ascii"),
        "fingerprint": public_key_fingerprint(raw_public),
        "createdAt": _iso_now(),
    }
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def load_witness_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).expanduser().read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("witness private key must be Ed25519")
    return key


def load_witness_public_key(path: str | Path) -> bytes:
    document = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != PUBLIC_KEY_SCHEMA:
        raise ValueError("witness public key document has an unexpected schema")
    raw = base64.b64decode(document["publicKey"], validate=True)
    if len(raw) != 32:
        raise ValueError("witness public key must be 32 bytes")
    if document.get("fingerprint") != public_key_fingerprint(raw):
        raise ValueError("witness public key fingerprint mismatch")
    return raw


# --------------------------------------------------------------------------- receipts


def sign_receipt(private_key: Ed25519PrivateKey, body: dict[str, Any]) -> dict[str, Any]:
    signature = private_key.sign(_canonical(body))
    return {"body": dict(body), "signature": base64.b64encode(signature).decode("ascii")}


def _verify_receipt_signature(receipt: Any, trusted_public_key: bytes) -> str | None:
    """Return a rejection reason, or None when the receipt is well-formed and signed."""
    if not isinstance(receipt, dict) or set(receipt) != {"body", "signature"}:
        return "receipt_invalid"
    body = receipt["body"]
    if (
        not isinstance(body, dict)
        or set(body) != _BODY_KEYS
        or body["schema"] != RECEIPT_SCHEMA
        or type(body["witnessSequence"]) is not int
        or body["witnessSequence"] < 1
        or type(body["eventCount"]) is not int
        or body["eventCount"] < 0
        or not _is_hex64(body["rootHash"])
        or not _is_hex64(body["previousReceiptHash"])
        or not isinstance(body["issuedAt"], str)
    ):
        return "receipt_schema_invalid"
    try:
        signature = base64.b64decode(receipt["signature"], validate=True)
        if len(signature) != 64:
            return "receipt_signature_invalid"
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(signature, _canonical(body))
    except (InvalidSignature, ValueError, TypeError, UnicodeError):
        return "receipt_signature_invalid"
    return None


def verify_receipt_chain(receipts: list[Any], trusted_public_key: bytes) -> dict[str, Any]:
    """Verify every receipt and the links between them; return the newest body."""
    if not isinstance(trusted_public_key, bytes) or len(trusted_public_key) != 32:
        return {"status": "rejected", "reason": "trusted_key_unavailable"}
    previous_hash = ZERO_HASH
    previous_count = 0
    latest: dict[str, Any] | None = None
    for expected_sequence, receipt in enumerate(receipts, 1):
        reason = _verify_receipt_signature(receipt, trusted_public_key)
        if reason:
            return {"status": "rejected", "reason": reason, "witnessSequence": expected_sequence}
        body = receipt["body"]
        if body["witnessSequence"] != expected_sequence:
            return {"status": "rejected", "reason": "receipt_sequence_gap", "witnessSequence": expected_sequence}
        if body["previousReceiptHash"] != previous_hash:
            return {"status": "rejected", "reason": "receipt_chain_broken", "witnessSequence": expected_sequence}
        if body["eventCount"] < previous_count:
            return {"status": "rejected", "reason": "receipt_count_decreased", "witnessSequence": expected_sequence}
        previous_hash = receipt_hash(receipt)
        previous_count = body["eventCount"]
        latest = body
    return {
        "status": "verified",
        "receiptCount": len(receipts),
        "latest": latest,
        "latestReceiptHash": previous_hash,
    }


def verify_ledger_against_witness(
    events: list[dict[str, Any]],
    latest_receipt_body: dict[str, Any] | None,
    *,
    minimum_event_count: int = 0,
) -> dict[str, Any]:
    """Check the database chain and that it is not behind the witness."""
    rejected = lambda reason, **extra: {"status": "rejected", "reason": reason, **extra}  # noqa: E731
    if type(minimum_event_count) is not int or minimum_event_count < 0:
        return rejected("invalid_minimum_event_count")
    if not isinstance(events, list):
        return rejected("ledger_unavailable")

    previous = ZERO_HASH
    hashes: list[str] = []
    for expected_sequence, event in enumerate(events, 1):
        if (
            not isinstance(event, dict)
            or type(event.get("sequence")) is not int
            or event["sequence"] != expected_sequence
            or event.get("previousHash") != previous
        ):
            return rejected("ledger_invalid", sequence=expected_sequence)
        calculated = sha256_json({key: value for key, value in event.items() if key != "hash"})
        if event.get("hash") != calculated:
            return rejected("ledger_invalid", sequence=expected_sequence)
        previous = calculated
        hashes.append(calculated)

    witnessed = latest_receipt_body["eventCount"] if latest_receipt_body else 0
    if witnessed < minimum_event_count:
        return rejected("witness_rollback", witnessedEventCount=witnessed, minimumEventCount=minimum_event_count)
    if len(events) < minimum_event_count:
        return rejected("ledger_rollback", eventCount=len(events), minimumEventCount=minimum_event_count)
    if latest_receipt_body is not None:
        if len(events) < witnessed:
            return rejected("ledger_rollback", eventCount=len(events), witnessedEventCount=witnessed)
        expected_root = hashes[witnessed - 1] if witnessed else ZERO_HASH
        if expected_root != latest_receipt_body["rootHash"]:
            return rejected("witness_root_mismatch", witnessedEventCount=witnessed)
    return {
        "status": "verified",
        "eventCount": len(events),
        "witnessedEventCount": witnessed,
        "lagEvents": len(events) - witnessed,
        "rootHash": previous,
    }


# --------------------------------------------------------------------------- storage


class WitnessStore(Protocol):
    """Where receipts live.  A remote (HTTP / other host) store can implement this."""

    def read_receipts(self) -> list[Any]: ...
    def append_receipt(self, receipt: dict[str, Any]) -> None: ...
    def describe(self) -> dict[str, Any]: ...


class FileWitnessStore:
    """Append-only JSON-lines witness log, fsync'd on every receipt."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory).expanduser().resolve()
        self.path = self.directory / WITNESS_LOG_FILENAME

    def read_receipts(self) -> list[Any]:
        if self.path.is_symlink():
            raise WitnessError("store_unsafe", "witness log must not be a symlink")
        if not self.path.exists():
            return []
        receipts: list[Any] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    receipts.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise WitnessError("store_corrupt", "unreadable witness line") from exc
        return receipts

    def append_receipt(self, receipt: dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        line = json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

    def describe(self) -> dict[str, Any]:
        return {"kind": "file", "location": str(self.path)}


# --------------------------------------------------------------------------- ledger wrapper


class WitnessedLedger:
    """Wrap an event ledger so every append is followed by a signed witness receipt."""

    def __init__(
        self,
        ledger: Any,
        store: WitnessStore,
        *,
        private_key: Ed25519PrivateKey,
        trusted_public_key: bytes,
        minimum_event_count: int = 0,
    ) -> None:
        raw = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if raw != trusted_public_key:
            raise WitnessError("key_mismatch", "witness private key does not match the trusted public key")
        self.inner = ledger
        self.store = store
        self._private_key = private_key
        self._trusted_public_key = trusted_public_key
        self.minimum_event_count = minimum_event_count
        self._lock = RLock()
        self._latest: dict[str, Any] | None = None
        self._latest_hash = ZERO_HASH
        self.degraded_reason: str | None = None
        self.last_verification: dict[str, Any] | None = None

    # -- verification -------------------------------------------------------

    def verify_now(self) -> dict[str, Any]:
        """Re-read the witness log and check the database against it."""
        with self._lock:
            try:
                chain = verify_receipt_chain(self.store.read_receipts(), self._trusted_public_key)
            except WitnessError as exc:
                return {"status": "rejected", "reason": exc.reason}
            except OSError:
                return {"status": "rejected", "reason": "store_unavailable"}
            if chain["status"] != "verified":
                return chain
            result = verify_ledger_against_witness(
                self.inner.export(),
                chain["latest"],
                minimum_event_count=self.minimum_event_count,
            )
            if result["status"] == "verified":
                self._latest = chain["latest"]
                self._latest_hash = chain["latestReceiptHash"]
                result["receiptCount"] = chain["receiptCount"]
            self.last_verification = result
            return result

    def startup(self) -> dict[str, Any]:
        """Fail-closed startup check; writes a catch-up receipt when the DB is ahead."""
        result = self.verify_now()
        if result["status"] != "verified":
            raise WitnessError(result["reason"], "startup stopped; the ledger does not match the witness")
        if self._latest is None or result["lagEvents"] > 0:
            self._record(result["eventCount"], result["rootHash"])
        return self.status()

    # -- recording ------------------------------------------------------------

    def _record(self, event_count: int, root_hash: str) -> None:
        body = {
            "schema": RECEIPT_SCHEMA,
            "witnessSequence": (self._latest["witnessSequence"] + 1) if self._latest else 1,
            "eventCount": event_count,
            "rootHash": root_hash,
            "previousReceiptHash": self._latest_hash,
            "issuedAt": _iso_now(),
        }
        receipt = sign_receipt(self._private_key, body)
        self.store.append_receipt(receipt)
        self._latest = body
        self._latest_hash = receipt_hash(receipt)

    def ensure_healthy(self) -> bool:
        """Try to leave the degraded state; True when new events may be accepted."""
        with self._lock:
            if self.degraded_reason is None:
                return True
            result = self.verify_now()
            if result["status"] != "verified":
                self.degraded_reason = result["reason"]
                return False
            try:
                if result["lagEvents"] > 0 or self._latest is None:
                    self._record(result["eventCount"], result["rootHash"])
            except OSError:
                self.degraded_reason = "store_write_failed"
                return False
            self.degraded_reason = None
            return True

    def append(self, contract_id: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not self.ensure_healthy():
                raise WitnessError("unavailable", self.degraded_reason or "")
            event = self.inner.append(contract_id, event_type, payload)
            try:
                self._record(int(event["sequence"]), str(event["hash"]))
            except Exception:  # the event is durable; the witness only lags
                self.degraded_reason = "store_write_failed"
            return event

    # -- read-through ---------------------------------------------------------

    @property
    def root_hash(self) -> str:
        return self.inner.root_hash

    def events_for(self, contract_id: str) -> list[dict[str, Any]]:
        return self.inner.events_for(contract_id)

    def export(self) -> list[dict[str, Any]]:
        return self.inner.export()

    def verify(self) -> bool:
        return self.inner.verify() and self.verify_now()["status"] == "verified"

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "control": "C03",
                "status": "degraded" if self.degraded_reason else "ok",
                "reason": self.degraded_reason,
                "witnessedEventCount": self._latest["eventCount"] if self._latest else 0,
                "receiptCount": self._latest["witnessSequence"] if self._latest else 0,
                "store": self.store.describe(),
                "publicKeyFingerprint": public_key_fingerprint(self._trusted_public_key),
            }


def attach_witness(
    gateway: Any,
    store: WitnessStore,
    *,
    private_key: Ed25519PrivateKey,
    trusted_public_key: bytes,
    minimum_event_count: int = 0,
) -> WitnessedLedger:
    """Verify the gateway's ledger against the witness and route appends through it."""
    witnessed = WitnessedLedger(
        gateway.ledger,
        store,
        private_key=private_key,
        trusted_public_key=trusted_public_key,
        minimum_event_count=minimum_event_count,
    )
    witnessed.startup()
    gateway.ledger = witnessed
    return witnessed
