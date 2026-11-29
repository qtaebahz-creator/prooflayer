from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from .keyring import public_verifiers, revoked_key_ids
from .ledger import canonical_json


TRUST_ANCHOR_FORMAT = "prooflayer-trust-anchor/0.1"


def public_keyring_digest(document: dict[str, Any]) -> str:
    """Return the canonical SHA-256 digest of a validated public keyring."""
    public_verifiers(document)
    return "sha256:" + hashlib.sha256(canonical_json(document)).hexdigest()


def _anchor_id(document: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in document.items() if key != "anchorId"}
    return "anchor-sha256-" + hashlib.sha256(canonical_json(unsigned)).hexdigest()


def build_trust_anchor(
    public_keyring: dict[str, Any],
    *,
    trust_domain: str = "prooflayer-local",
) -> dict[str, Any]:
    """Build a deterministic, secret-free pin for independent distribution."""
    domain = trust_domain.strip()
    if not domain or len(domain) > 200:
        raise ValueError("trust domain must contain between 1 and 200 characters")
    public_verifiers(public_keyring)
    active_key_id = str(public_keyring.get("activeKeyId", ""))
    active = next(
        record for record in public_keyring["keys"] if record.get("keyId") == active_key_id
    )
    anchor: dict[str, Any] = {
        "format": TRUST_ANCHOR_FORMAT,
        "trustDomain": domain,
        "keyring": {
            "format": public_keyring.get("format"),
            "sha256": public_keyring_digest(public_keyring),
            "activeKeyId": active_key_id,
            "activeKeyFingerprint": active.get("fingerprint"),
            "rotationCount": len(public_keyring.get("rotations", [])),
            "revocationCount": len(public_keyring.get("revocations", [])),
        },
        "policy": {
            "requireExactKeyringDigest": True,
            "rejectRevokedSigningKeys": True,
        },
    }
    anchor["anchorId"] = _anchor_id(anchor)
    return anchor


def validate_trust_anchor(document: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(document, dict) or document.get("format") != TRUST_ANCHOR_FORMAT:
        raise ValueError("unsupported trust anchor format")
    domain = document.get("trustDomain")
    keyring = document.get("keyring")
    policy = document.get("policy")
    if not isinstance(domain, str) or not domain.strip() or len(domain) > 200:
        raise ValueError("trust anchor has an invalid trust domain")
    if not isinstance(keyring, dict):
        raise ValueError("trust anchor keyring pin is missing")
    required_strings = (
        "format",
        "sha256",
        "activeKeyId",
        "activeKeyFingerprint",
    )
    if any(not isinstance(keyring.get(name), str) or not keyring[name] for name in required_strings):
        raise ValueError("trust anchor keyring pin is incomplete")
    if not str(keyring["sha256"]).startswith("sha256:") or len(str(keyring["sha256"])) != 71:
        raise ValueError("trust anchor keyring digest is invalid")
    if not str(keyring["activeKeyFingerprint"]).startswith("sha256:"):
        raise ValueError("trust anchor active key fingerprint is invalid")
    for name in ("rotationCount", "revocationCount"):
        if not isinstance(keyring.get(name), int) or keyring[name] < 0:
            raise ValueError("trust anchor keyring counters are invalid")
    if not isinstance(policy, dict) or policy.get("requireExactKeyringDigest") is not True:
        raise ValueError("trust anchor must require an exact keyring digest")
    if policy.get("rejectRevokedSigningKeys") is not True:
        raise ValueError("trust anchor must reject revoked signing keys")
    if document.get("anchorId") != _anchor_id(document):
        raise ValueError("trust anchor ID does not match its contents")
    return deepcopy(document)


def load_trust_anchor(path: str | Path) -> dict[str, Any]:
    document = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    return validate_trust_anchor(document)


def verify_trust_anchor(
    public_keyring: dict[str, Any],
    trust_anchor: dict[str, Any],
) -> tuple[bool, str]:
    try:
        validate_trust_anchor(trust_anchor)
        public_verifiers(public_keyring)
        pin = trust_anchor["keyring"]
        active_key_id = str(public_keyring.get("activeKeyId", ""))
        active = next(
            record for record in public_keyring["keys"] if record.get("keyId") == active_key_id
        )
        matches = (
            pin.get("format") == public_keyring.get("format")
            and pin.get("sha256") == public_keyring_digest(public_keyring)
            and pin.get("activeKeyId") == active_key_id
            and pin.get("activeKeyFingerprint") == active.get("fingerprint")
            and pin.get("rotationCount") == len(public_keyring.get("rotations", []))
            and pin.get("revocationCount") == len(revoked_key_ids(public_keyring))
        )
        return (True, "trust_anchor_matches_keyring") if matches else (False, "trust_anchor_keyring_mismatch")
    except (KeyError, StopIteration, TypeError, ValueError):
        return False, "trust_anchor_invalid"


def write_trust_anchor(
    public_keyring: dict[str, Any],
    path: str | Path,
    *,
    trust_domain: str = "prooflayer-local",
) -> dict[str, Any]:
    document = build_trust_anchor(public_keyring, trust_domain=trust_domain)
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(target.suffix + ".new")
    temporary.write_text(
        json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(target)
    return document
