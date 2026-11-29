from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
from typing import Any, Iterable, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ledger import canonical_json


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def public_key_fingerprint(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


class Signer(Protocol):
    def sign(self, payload: dict[str, Any]) -> dict[str, str]: ...
    def verify(self, payload: dict[str, Any], signature: dict[str, str]) -> bool: ...


class HMACSigner:
    """Legacy signer retained for verification of v0.4 receipts."""

    algorithm = "hmac-sha256"

    def __init__(self, secret: bytes, key_id: str = "development-key") -> None:
        if len(secret) < 16:
            raise ValueError("HMAC development secret must be at least 16 bytes")
        self._secret = secret
        self.key_id = key_id

    def sign(self, payload: dict[str, Any]) -> dict[str, str]:
        digest = hmac.new(self._secret, canonical_json(payload), hashlib.sha256).digest()
        return {"algorithm": self.algorithm, "keyId": self.key_id, "value": _b64url_encode(digest)}

    def verify(self, payload: dict[str, Any], signature: dict[str, str]) -> bool:
        if signature.get("algorithm") != self.algorithm or signature.get("keyId") != self.key_id:
            return False
        return hmac.compare_digest(self.sign(payload)["value"], str(signature.get("value", "")))


class Ed25519PublicVerifier:
    algorithm = "ed25519"

    def __init__(self, public_key: Ed25519PublicKey, key_id: str) -> None:
        self.public_key = public_key
        self.key_id = key_id

    @classmethod
    def from_public_bytes(cls, value: bytes, key_id: str) -> "Ed25519PublicVerifier":
        return cls(Ed25519PublicKey.from_public_bytes(value), key_id)

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "Ed25519PublicVerifier":
        if record.get("algorithm") != cls.algorithm:
            raise ValueError("public key record must use Ed25519")
        key_id = str(record.get("keyId", ""))
        if not key_id:
            raise ValueError("public key record is missing keyId")
        raw = _b64url_decode(str(record.get("publicKey", "")))
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must contain 32 bytes")
        if record.get("fingerprint") != public_key_fingerprint(raw):
            raise ValueError("public key fingerprint does not match the key")
        return cls.from_public_bytes(raw, key_id)

    @property
    def public_bytes(self) -> bytes:
        return self.public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @property
    def fingerprint(self) -> str:
        return public_key_fingerprint(self.public_bytes)

    def verify(self, payload: dict[str, Any], signature: dict[str, str]) -> bool:
        if signature.get("algorithm") != self.algorithm or signature.get("keyId") != self.key_id:
            return False
        try:
            self.public_key.verify(_b64url_decode(str(signature.get("value", ""))), canonical_json(payload))
            return True
        except (InvalidSignature, TypeError, ValueError):
            return False


class Ed25519Signer(Ed25519PublicVerifier):
    def __init__(self, private_key: Ed25519PrivateKey, key_id: str | None = None) -> None:
        self.private_key = private_key
        public = private_key.public_key()
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        super().__init__(public, key_id or f"receipt-ed25519-{hashlib.sha256(raw).hexdigest()[:16]}")

    @classmethod
    def generate(cls) -> "Ed25519Signer":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, value: bytes) -> "Ed25519Signer":
        key = serialization.load_pem_private_key(value, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("receipt private key must be Ed25519")
        return cls(key)

    @classmethod
    def from_private_key_path(cls, path: str | Path) -> "Ed25519Signer":
        return cls.from_private_bytes(Path(path).expanduser().read_bytes())

    def private_pem(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def public_record(self, *, status: str = "active", created_at: str | None = None) -> dict[str, Any]:
        record: dict[str, Any] = {
            "keyId": self.key_id,
            "algorithm": self.algorithm,
            "publicKey": _b64url_encode(self.public_bytes),
            "fingerprint": self.fingerprint,
            "status": status,
        }
        if created_at:
            record["createdAt"] = created_at
        return record

    def sign(self, payload: dict[str, Any]) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "keyId": self.key_id,
            "fingerprint": self.fingerprint,
            "value": _b64url_encode(self.private_key.sign(canonical_json(payload))),
        }


class CompositeSigner:
    """Sign with the active Ed25519 key; verify active, retired, and legacy keys."""

    def __init__(
        self,
        active_signer: Ed25519Signer,
        public_verifiers: Iterable[Ed25519PublicVerifier] = (),
        legacy_signers: Iterable[Signer] = (),
        *,
        public_keyring: dict[str, Any] | None = None,
    ) -> None:
        self.active_signer = active_signer
        self.key_id = active_signer.key_id
        self.algorithm = active_signer.algorithm
        self.public_keyring = public_keyring
        self._ed25519 = {active_signer.key_id: active_signer}
        for verifier in public_verifiers:
            self._ed25519[verifier.key_id] = verifier
        self._legacy = list(legacy_signers)

    def sign(self, payload: dict[str, Any]) -> dict[str, str]:
        return self.active_signer.sign(payload)

    def verify(self, payload: dict[str, Any], signature: dict[str, str]) -> bool:
        if signature.get("algorithm") == "ed25519":
            verifier = self._ed25519.get(str(signature.get("keyId", "")))
            return bool(verifier and verifier.verify(payload, signature))
        return any(verifier.verify(payload, signature) for verifier in self._legacy)
