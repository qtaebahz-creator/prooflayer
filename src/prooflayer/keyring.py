from __future__ import annotations

import json
import os
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .signing import CompositeSigner, Ed25519PublicVerifier, Ed25519Signer, HMACSigner


LEGACY_KEYRING_FORMAT = "prooflayer-public-keyring/0.1"
KEYRING_FORMAT = "prooflayer-public-keyring/0.2"
SUPPORTED_KEYRING_FORMATS = {LEGACY_KEYRING_FORMAT, KEYRING_FORMAT}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _write_private(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".new")
    temporary.write_bytes(content)
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    temporary.replace(path)


def _write_public(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".new")
    temporary.write_text(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _key_map(document: dict[str, Any]) -> dict[str, Ed25519PublicVerifier]:
    keyring_format = document.get("format")
    if keyring_format not in SUPPORTED_KEYRING_FORMATS:
        raise ValueError("unsupported public keyring format")
    keys = document.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("public keyring must contain at least one key")
    verifiers: dict[str, Ed25519PublicVerifier] = {}
    for record in keys:
        if not isinstance(record, dict):
            raise ValueError("public key records must be objects")
        verifier = Ed25519PublicVerifier.from_record(record)
        if verifier.key_id in verifiers:
            raise ValueError("public keyring contains a duplicate keyId")
        verifiers[verifier.key_id] = verifier
    active_key_id = str(document.get("activeKeyId", ""))
    active_records = [item for item in keys if item.get("status") == "active"]
    if active_key_id not in verifiers or len(active_records) != 1 or active_records[0].get("keyId") != active_key_id:
        raise ValueError("public keyring must have exactly one valid active key")

    rotations = document.get("rotations", [])
    if not isinstance(rotations, list):
        raise ValueError("public keyring rotations must be an array")
    previous_to: str | None = None
    for index, rotation in enumerate(rotations):
        if not isinstance(rotation, dict) or not isinstance(rotation.get("transition"), dict):
            raise ValueError("rotation transition is missing")
        transition = rotation["transition"]
        old_id = str(transition.get("fromKeyId", ""))
        new_id = str(transition.get("toKeyId", ""))
        if old_id not in verifiers or new_id not in verifiers or old_id == new_id:
            raise ValueError("rotation references an unknown public key")
        if index and old_id != previous_to:
            raise ValueError("public key rotation chain is not continuous")
        if not isinstance(rotation.get("oldSignature"), dict) or not verifiers[old_id].verify(transition, rotation["oldSignature"]):
            raise ValueError("rotation old-key signature is invalid")
        if not isinstance(rotation.get("newSignature"), dict) or not verifiers[new_id].verify(transition, rotation["newSignature"]):
            raise ValueError("rotation new-key signature is invalid")
        previous_to = new_id
    if rotations and previous_to != active_key_id:
        raise ValueError("rotation chain does not end at the active key")

    chain_ids = (
        [str(rotations[0]["transition"]["fromKeyId"])]
        + [str(item["transition"]["toKeyId"]) for item in rotations]
        if rotations
        else [active_key_id]
    )
    if keyring_format == KEYRING_FORMAT:
        if len(chain_ids) != len(keys) or set(chain_ids) != set(verifiers):
            raise ValueError("public keyring keys must form one complete rotation chain")
        if any(record.get("status") not in {"active", "retired", "revoked"} for record in keys):
            raise ValueError("public key records must declare a supported status")

    revocations = document.get("revocations", [])
    if not isinstance(revocations, list):
        raise ValueError("public keyring revocations must be an array")
    if keyring_format == LEGACY_KEYRING_FORMAT and revocations:
        raise ValueError("key revocations require public keyring format 0.2")
    positions = {key_id: index for index, key_id in enumerate(chain_ids)}
    revoked_ids: set[str] = set()
    records = {str(record.get("keyId", "")): record for record in keys}
    for revocation in revocations:
        if not isinstance(revocation, dict) or not isinstance(revocation.get("statement"), dict):
            raise ValueError("key revocation statement is missing")
        statement = revocation["statement"]
        key_id = str(statement.get("keyId", ""))
        authorized_by = str(statement.get("authorizedByKeyId", ""))
        revoked_at = statement.get("revokedAt")
        reason = statement.get("reason")
        if key_id not in verifiers or authorized_by not in verifiers or key_id == authorized_by:
            raise ValueError("key revocation references an unknown or invalid key")
        if key_id == active_key_id:
            raise ValueError("the active key cannot be revoked; rotate it first")
        if key_id in revoked_ids:
            raise ValueError("public keyring contains a duplicate key revocation")
        if positions.get(authorized_by, -1) <= positions.get(key_id, -1):
            raise ValueError("key revocation must be authorized by a later key")
        if not isinstance(revoked_at, str) or not revoked_at or not isinstance(reason, str) or not reason.strip():
            raise ValueError("key revocation must include revokedAt and reason")
        signature = revocation.get("signature")
        if not isinstance(signature, dict) or not verifiers[authorized_by].verify(statement, signature):
            raise ValueError("key revocation signature is invalid")
        record = records[key_id]
        if (
            record.get("status") != "revoked"
            or record.get("revokedAt") != revoked_at
            or record.get("revocationReason") != reason
        ):
            raise ValueError("revoked public key record does not match its revocation statement")
        revoked_ids.add(key_id)
    recorded_revocations = {
        str(record.get("keyId", ""))
        for record in keys
        if record.get("status") == "revoked"
    }
    if recorded_revocations != revoked_ids:
        raise ValueError("revoked public key records require signed revocation statements")
    return verifiers


def load_public_keyring(path: str | Path) -> dict[str, Any]:
    document = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("public keyring must contain a JSON object")
    _key_map(document)
    return document


def public_verifiers(document: dict[str, Any]) -> dict[str, Ed25519PublicVerifier]:
    """Validate a public keyring and return verifiers keyed by stable key ID."""
    verifiers = _key_map(document)
    revoked = {
        str(record.get("keyId", ""))
        for record in document.get("keys", [])
        if isinstance(record, dict) and record.get("status") == "revoked"
    }
    return {key_id: verifier for key_id, verifier in verifiers.items() if key_id not in revoked}


def revoked_key_ids(document: dict[str, Any]) -> set[str]:
    """Validate a keyring and return every hard-revoked signing key ID."""
    _key_map(document)
    return {
        str(record.get("keyId", ""))
        for record in document.get("keys", [])
        if isinstance(record, dict) and record.get("status") == "revoked"
    }


def initialize_keyring(private_key_path: str | Path, public_keyring_path: str | Path) -> dict[str, Any]:
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_keyring_path).expanduser()
    if private_path.is_file() != public_path.is_file():
        raise ValueError("receipt private key and public keyring must both exist or both be absent")
    if private_path.is_file():
        return key_status(private_path, public_path)
    signer = Ed25519Signer.generate()
    document = {
        "format": KEYRING_FORMAT,
        "activeKeyId": signer.key_id,
        "keys": [signer.public_record(created_at=_iso_now())],
        "rotations": [],
        "revocations": [],
    }
    _write_private(private_path, signer.private_pem())
    try:
        _write_public(public_path, document)
    except Exception:
        private_path.unlink(missing_ok=True)
        raise
    return key_status(private_path, public_path)


def key_status(private_key_path: str | Path, public_keyring_path: str | Path) -> dict[str, Any]:
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_keyring_path).expanduser()
    signer = Ed25519Signer.from_private_key_path(private_path)
    document = load_public_keyring(public_path)
    verifiers = _key_map(document)
    if signer.key_id != document.get("activeKeyId") or verifiers[signer.key_id].public_bytes != signer.public_bytes:
        raise ValueError("receipt private key does not match active public key")
    return {
        "valid": True,
        "format": document.get("format"),
        "activeKeyId": signer.key_id,
        "fingerprint": signer.fingerprint,
        "keyCount": len(verifiers),
        "rotationCount": len(document.get("rotations", [])),
        "revocationCount": len(document.get("revocations", [])),
        "keys": [
            {
                "keyId": record.get("keyId"),
                "fingerprint": record.get("fingerprint"),
                "status": record.get("status"),
            }
            for record in document.get("keys", [])
        ],
        "privateKeyPath": str(private_path.resolve()),
        "publicKeyringPath": str(public_path.resolve()),
    }


def load_composite_signer(
    private_key_path: str | Path,
    public_keyring_path: str | Path,
    *,
    legacy_hmac_secret: bytes | None = None,
    legacy_key_id: str = "pilot-receipt-key",
) -> CompositeSigner:
    signer = Ed25519Signer.from_private_key_path(private_key_path)
    document = load_public_keyring(public_keyring_path)
    verifiers = _key_map(document)
    if document.get("activeKeyId") != signer.key_id or verifiers[signer.key_id].public_bytes != signer.public_bytes:
        raise ValueError("active receipt private key does not match public keyring")
    legacy = [HMACSigner(legacy_hmac_secret, legacy_key_id)] if legacy_hmac_secret else []
    allowed_verifiers = public_verifiers(document)
    return CompositeSigner(signer, allowed_verifiers.values(), legacy, public_keyring=deepcopy(document))


def rotate_keyring(private_key_path: str | Path, public_keyring_path: str | Path, archive_directory: str | Path) -> dict[str, Any]:
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_keyring_path).expanduser()
    archive_path = Path(archive_directory).expanduser()
    old_private = private_path.read_bytes()
    old_signer = Ed25519Signer.from_private_bytes(old_private)
    document = load_public_keyring(public_path)
    if document.get("activeKeyId") != old_signer.key_id:
        raise ValueError("current receipt private key does not match public keyring")

    new_signer = Ed25519Signer.generate()
    rotated_at = _iso_now()
    transition = {
        "fromKeyId": old_signer.key_id,
        "toKeyId": new_signer.key_id,
        "rotatedAt": rotated_at,
        "newKeyFingerprint": new_signer.fingerprint,
    }
    updated = deepcopy(document)
    updated["format"] = KEYRING_FORMAT
    updated.setdefault("revocations", [])
    for record in updated["keys"]:
        if record.get("keyId") == old_signer.key_id:
            record["status"] = "retired"
            record["retiredAt"] = rotated_at
    updated["keys"].append(new_signer.public_record(created_at=rotated_at))
    updated["activeKeyId"] = new_signer.key_id
    updated.setdefault("rotations", []).append({
        "transition": transition,
        "oldSignature": old_signer.sign(transition),
        "newSignature": new_signer.sign(transition),
    })
    _key_map(updated)

    archive_path.mkdir(parents=True, exist_ok=True)
    retired_path = archive_path / f"{old_signer.key_id}.pem"
    if retired_path.exists():
        raise ValueError("retired private key archive already exists")
    retired_path.write_bytes(old_private)
    try:
        os.chmod(retired_path, 0o600)
    except OSError:
        pass
    try:
        _write_private(private_path, new_signer.private_pem())
        _write_public(public_path, updated)
    except Exception:
        _write_private(private_path, old_private)
        retired_path.unlink(missing_ok=True)
        raise
    return key_status(private_path, public_path)


def revoke_key(
    private_key_path: str | Path,
    public_keyring_path: str | Path,
    key_id: str,
    reason: str,
) -> dict[str, Any]:
    """Hard-revoke one retired key using the current active receipt identity."""
    private_path = Path(private_key_path).expanduser()
    public_path = Path(public_keyring_path).expanduser()
    active_signer = Ed25519Signer.from_private_key_path(private_path)
    document = load_public_keyring(public_path)
    verifiers = _key_map(document)
    if document.get("activeKeyId") != active_signer.key_id:
        raise ValueError("current receipt private key does not match public keyring")
    target_id = key_id.strip()
    cleaned_reason = reason.strip()
    if not target_id or target_id not in verifiers:
        raise ValueError("revocation target is not present in the public keyring")
    if target_id == active_signer.key_id:
        raise ValueError("the active key cannot be revoked; rotate it first")
    if not cleaned_reason or len(cleaned_reason) > 200:
        raise ValueError("revocation reason must contain between 1 and 200 characters")
    target = next(record for record in document["keys"] if record.get("keyId") == target_id)
    if target.get("status") == "revoked":
        raise ValueError("the selected key is already revoked")
    if target.get("status") != "retired":
        raise ValueError("only a retired key can be revoked")

    revoked_at = _iso_now()
    statement = {
        "keyId": target_id,
        "revokedAt": revoked_at,
        "reason": cleaned_reason,
        "authorizedByKeyId": active_signer.key_id,
    }
    updated = deepcopy(document)
    updated["format"] = KEYRING_FORMAT
    updated.setdefault("revocations", [])
    updated_target = next(record for record in updated["keys"] if record.get("keyId") == target_id)
    updated_target["status"] = "revoked"
    updated_target["revokedAt"] = revoked_at
    updated_target["revocationReason"] = cleaned_reason
    updated["revocations"].append(
        {
            "statement": statement,
            "signature": active_signer.sign(statement),
        }
    )
    _key_map(updated)
    _write_public(public_path, updated)
    status = key_status(private_path, public_path)
    return {
        **status,
        "revokedKeyId": target_id,
        "revokedAt": revoked_at,
        "revocationReason": cleaned_reason,
        "requiresTrustAnchorRedistribution": True,
    }
