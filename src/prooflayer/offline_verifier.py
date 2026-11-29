from __future__ import annotations

import hashlib
import json
import os
import zipfile
import zlib
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .keyring import load_public_keyring, public_verifiers, revoked_key_ids
from .ledger import ZERO_HASH, sha256_json
from .signing import Ed25519PublicVerifier, HMACSigner
from .trust import load_trust_anchor, validate_trust_anchor, verify_trust_anchor


MAX_ARCHIVE_FILES = 100
MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
SUPPORTED_BUNDLE_FORMATS = {
    "prooflayer-evidence-bundle/0.2",
    "prooflayer-evidence-bundle/0.3",
    "prooflayer-evidence-bundle/0.5",
    "prooflayer-evidence-bundle/0.6",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _is_safe_archive_name(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        bool(name)
        and not name.startswith(("/", "\\"))
        and "\\" not in name
        and not path.is_absolute()
        and ".." not in path.parts
        and not name.endswith("/")
    )


def _verify_hmac_signature(
    payload: dict[str, Any],
    signature: Any,
    secret: bytes | None,
) -> tuple[bool, str]:
    if not isinstance(signature, dict):
        return False, "signature_missing"
    if signature.get("algorithm") != "hmac-sha256":
        return False, "unsupported_signature_algorithm"
    if secret is None:
        return False, "verification_secret_unavailable"
    key_id = str(signature.get("keyId", ""))
    if not key_id:
        return False, "signature_key_id_missing"
    try:
        valid = HMACSigner(secret, key_id).verify(payload, signature)
    except ValueError:
        return False, "verification_secret_invalid"
    return (True, "signature_valid") if valid else (False, "signature_invalid")


def _verify_public_signature(
    payload: dict[str, Any],
    signature: Any,
    verifiers: dict[str, Ed25519PublicVerifier],
    revoked_keys: set[str] | None = None,
) -> tuple[bool, str]:
    if not isinstance(signature, dict):
        return False, "signature_missing"
    if signature.get("algorithm") != "ed25519":
        return False, "unsupported_signature_algorithm"
    key_id = str(signature.get("keyId", ""))
    if key_id in (revoked_keys or set()):
        return False, "signature_key_revoked"
    verifier = verifiers.get(key_id)
    if verifier is None:
        return False, "signature_key_not_trusted"
    return (True, "signature_valid") if verifier.verify(payload, signature) else (False, "signature_invalid")


def _load_embedded_keyring(files: dict[str, bytes]) -> dict[str, Any] | None:
    value = files.get("public-keys.json")
    if value is None:
        return None
    try:
        document = json.loads(value.decode("utf-8"))
        if not isinstance(document, dict):
            return None
        public_verifiers(document)
        return document
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return None


class _ReportBuilder:
    def __init__(self, bundle_path: Path) -> None:
        self.bundle_path = bundle_path
        self.checks: list[dict[str, Any]] = []
        self.contract_id: str | None = None
        self.bundle_format: str | None = None
        self.trust_level: str | None = None

    def check(
        self,
        check_id: str,
        passed: bool,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> bool:
        item: dict[str, Any] = {
            "id": check_id,
            "status": "pass" if passed else "fail",
            "message": message,
        }
        if details:
            item["details"] = details
        self.checks.append(item)
        return passed

    def finish(self) -> dict[str, Any]:
        passed = all(item["status"] == "pass" for item in self.checks)
        return {
            "format": "prooflayer-offline-verification/0.1",
            "verifierVersion": "0.6.0",
            "verifiedAt": _utc_now(),
            "bundle": self.bundle_path.name,
            "bundleFormat": self.bundle_format,
            "contractId": self.contract_id,
            "trustLevel": self.trust_level,
            "result": "PASS" if passed else "FAIL",
            "checks": self.checks,
        }


def _parse_json(
    files: dict[str, bytes],
    name: str,
    report: _ReportBuilder,
) -> Any | None:
    content = files.get(name)
    if content is None:
        report.check(f"json.{name}", False, f"{name} is missing")
        return None
    try:
        value = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        report.check(f"json.{name}", False, f"{name} is not valid UTF-8 JSON")
        return None
    report.check(f"json.{name}", True, f"{name} is valid JSON")
    return value


def _verify_events(
    events_document: Any,
    contract_id: str,
    report: _ReportBuilder,
) -> list[dict[str, Any]]:
    events = events_document.get("events") if isinstance(events_document, dict) else None
    if not isinstance(events, list):
        report.check("events.structure", False, "events.json must contain an events array")
        return []

    valid = True
    sequences: list[int] = []
    previous_event: dict[str, Any] | None = None
    for event in events:
        if not isinstance(event, dict):
            valid = False
            continue
        sequence = event.get("sequence")
        if not isinstance(sequence, int) or sequence < 1:
            valid = False
            continue
        sequences.append(sequence)
        material = {key: value for key, value in event.items() if key != "hash"}
        expected = sha256_json(material)
        if event.get("hash") != expected or event.get("contractId") != contract_id:
            valid = False
        if previous_event is not None:
            previous_sequence = previous_event.get("sequence")
            if sequence <= int(previous_sequence):
                valid = False
            if sequence == int(previous_sequence) + 1 and event.get("previousHash") != previous_event.get("hash"):
                valid = False
        previous_event = event

    if len(sequences) != len(set(sequences)):
        valid = False
    report.check(
        "events.integrity",
        valid,
        "contract events are self-hashed and ordered" if valid else "contract event integrity failed",
        details={"eventCount": len(events)},
    )
    return events if valid else []


def _verify_ledger_proof(
    proof_document: Any,
    events: list[dict[str, Any]],
    manifest: dict[str, Any],
    state: dict[str, Any],
    report: _ReportBuilder,
) -> list[dict[str, Any]]:
    entries = proof_document.get("events") if isinstance(proof_document, dict) else None
    if not isinstance(entries, list):
        report.check("ledger.proof", False, "ledger-proof.json must contain an events array")
        return []

    valid = True
    previous = ZERO_HASH
    by_sequence: dict[int, dict[str, Any]] = {}
    for expected_sequence, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            valid = False
            continue
        sequence = entry.get("sequence")
        event_hash = entry.get("hash")
        if (
            sequence != expected_sequence
            or entry.get("previousHash") != previous
            or not isinstance(event_hash, str)
            or len(event_hash) != 64
            or any(character not in "0123456789abcdef" for character in event_hash)
        ):
            valid = False
        else:
            by_sequence[sequence] = entry
            previous = event_hash

    root_hash = previous if entries else ZERO_HASH
    if manifest.get("ledgerRootHash") != root_hash:
        valid = False
    if manifest.get("ledgerEventCount") != len(entries):
        valid = False
    if state.get("ledgerRootHash") != root_hash:
        valid = False
    for event in events:
        proof = by_sequence.get(event.get("sequence"))
        if not proof or proof.get("hash") != event.get("hash") or proof.get("previousHash") != event.get("previousHash"):
            valid = False

    report.check(
        "ledger.proof",
        valid,
        "global ledger proof is continuous and anchors every exported event"
        if valid
        else "global ledger proof failed",
        details={"eventCount": len(entries), "rootHash": root_hash},
    )
    return entries if valid else []


def verify_evidence_bundle(
    bundle_path: str | Path,
    *,
    hmac_secret: bytes | None = None,
    public_keyring: dict[str, Any] | str | Path | None = None,
    trust_anchor: dict[str, Any] | str | Path | None = None,
) -> dict[str, Any]:
    """Verify a ProofLayer evidence bundle without starting ProofLayer services."""
    path = Path(bundle_path).expanduser().resolve()
    report = _ReportBuilder(path)
    if not path.is_file():
        report.check("bundle.open", False, "bundle file does not exist")
        return report.finish()

    try:
        archive = zipfile.ZipFile(path)
    except (
        OSError,
        ValueError,
        EOFError,
        NotImplementedError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
    ):
        report.check("bundle.open", False, "bundle is not a readable ZIP archive")
        return report.finish()

    with archive:
        infos = archive.infolist()
        names = [item.filename for item in infos]
        safe = (
            len(infos) <= MAX_ARCHIVE_FILES
            and len(names) == len(set(names))
            and all(_is_safe_archive_name(name) for name in names)
            and sum(item.file_size for item in infos) <= MAX_UNCOMPRESSED_BYTES
        )
        if not report.check(
            "bundle.safety",
            safe,
            "archive paths, count, and expanded size are safe" if safe else "unsafe ZIP structure",
            details={
                "fileCount": len(infos),
                "uncompressedBytes": sum(item.file_size for item in infos),
            },
        ):
            return report.finish()
        try:
            files = {item.filename: archive.read(item) for item in infos}
        except (
            OSError,
            RuntimeError,
            ValueError,
            EOFError,
            NotImplementedError,
            zlib.error,
            zipfile.BadZipFile,
        ):
            # Phase 222: corrupted deflate data raised zlib.error and crashed the
            # verifier instead of failing closed with a report.
            report.check("bundle.read", False, "archive payloads could not be read safely")
            return report.finish()

    pinned_document: dict[str, Any] | None = None
    if public_keyring is not None:
        try:
            pinned_document = (
                load_public_keyring(public_keyring)
                if isinstance(public_keyring, (str, Path))
                else public_keyring
            )
            if not isinstance(pinned_document, dict):
                raise ValueError("public keyring must contain an object")
            public_verifiers(pinned_document)
            report.check("keyring.pinned", True, "pinned public keyring is valid")
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            report.check("keyring.pinned", False, "pinned public keyring is invalid")
            return report.finish()

    anchor_document: dict[str, Any] | None = None
    if trust_anchor is not None:
        try:
            anchor_document = (
                load_trust_anchor(trust_anchor)
                if isinstance(trust_anchor, (str, Path))
                else validate_trust_anchor(trust_anchor)
            )
            report.check("trust_anchor.document", True, "pinned trust anchor is valid JSON")
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            report.trust_level = "trust-anchor-rejected"
            report.check("trust_anchor.document", False, "pinned trust anchor is invalid")
            return report.finish()

    manifest_value = _parse_json(files, "manifest.json", report)
    if not isinstance(manifest_value, dict):
        report.check("manifest.structure", False, "manifest.json must contain an object")
        return report.finish()
    manifest = manifest_value
    report.bundle_format = str(manifest.get("format", ""))
    manifest_contract_id = manifest.get("contractId")
    report.contract_id = (
        manifest_contract_id
        if isinstance(manifest_contract_id, str) and manifest_contract_id
        else None
    )
    format_valid = report.bundle_format in SUPPORTED_BUNDLE_FORMATS
    report.check(
        "manifest.format",
        format_valid,
        f"supported bundle format: {report.bundle_format}"
        if format_valid
        else "unsupported bundle format",
    )

    signature = manifest.get("signature")
    unsigned_manifest = {key: value for key, value in manifest.items() if key != "signature"}
    embedded_document = _load_embedded_keyring(files)
    if report.bundle_format in {"prooflayer-evidence-bundle/0.5", "prooflayer-evidence-bundle/0.6"}:
        report.check(
            "keyring.embedded",
            embedded_document is not None,
            "embedded public keyring is valid" if embedded_document is not None else "embedded public keyring is invalid or missing",
        )
    algorithm = signature.get("algorithm") if isinstance(signature, dict) else None
    selected_keyring = pinned_document if pinned_document is not None else embedded_document
    selected_verifiers: dict[str, Ed25519PublicVerifier] = {}
    selected_revoked_keys: set[str] = set()
    if isinstance(selected_keyring, dict):
        selected_verifiers = public_verifiers(selected_keyring)
        selected_revoked_keys = revoked_key_ids(selected_keyring)
        report.check(
            "keyring.revocations",
            True,
            f"keyring revocation policy is valid ({len(selected_revoked_keys)} revoked key(s))",
        )
    if anchor_document is not None:
        anchor_valid, anchor_reason = (
            verify_trust_anchor(selected_keyring, anchor_document)
            if isinstance(selected_keyring, dict)
            else (False, "public_keyring_unavailable")
        )
        report.check("trust_anchor.keyring", anchor_valid, anchor_reason)
        report.trust_level = "pinned-trust-anchor" if anchor_valid else "trust-anchor-rejected"
    if algorithm == "ed25519":
        if anchor_document is None:
            report.trust_level = "pinned-public-keyring" if pinned_document is not None else "embedded-self-asserted"
        manifest_signature_valid, manifest_signature_reason = (
            _verify_public_signature(
                unsigned_manifest,
                signature,
                selected_verifiers,
                selected_revoked_keys,
            )
            if isinstance(selected_keyring, dict)
            else (False, "public_keyring_unavailable")
        )
    else:
        if anchor_document is None:
            report.trust_level = "legacy-shared-secret"
        else:
            report.check(
                "trust_anchor.applicability",
                False,
                "a public trust anchor cannot authenticate a legacy HMAC bundle",
            )
        manifest_signature_valid, manifest_signature_reason = _verify_hmac_signature(unsigned_manifest, signature, hmac_secret)
    report.check(
        "manifest.signature",
        manifest_signature_valid,
        manifest_signature_reason,
    )

    listed = manifest.get("files")
    if not isinstance(listed, dict):
        report.check("manifest.files", False, "manifest files must be an object")
        return report.finish()
    expected_names = set(listed) | {"manifest.json"}
    exact_files = set(files) == expected_names
    report.check(
        "manifest.files",
        exact_files,
        "archive contains exactly the files declared by the manifest"
        if exact_files
        else "archive files do not match the manifest",
        details={
            "missing": sorted(expected_names - set(files)),
            "unexpected": sorted(set(files) - expected_names),
        },
    )

    for name, metadata in sorted(listed.items()):
        content = files.get(name)
        valid = (
            content is not None
            and isinstance(metadata, dict)
            and metadata.get("sizeBytes") == len(content)
            and metadata.get("sha256") == hashlib.sha256(content).hexdigest()
        )
        report.check(
            f"file.{name}",
            valid,
            f"{name} matches its size and SHA-256" if valid else f"{name} was changed or is missing",
        )

    contract = _parse_json(files, "contract.json", report)
    state = _parse_json(files, "state.json", report)
    events_document = _parse_json(files, "events.json", report)
    proof_document = _parse_json(files, "ledger-proof.json", report)
    receipt = _parse_json(files, "receipt.json", report) if "receipt.json" in files else None
    if not isinstance(contract, dict) or not isinstance(state, dict) or not isinstance(events_document, dict):
        report.check("bundle.consistency", False, "required JSON documents are invalid")
        return report.finish()

    contract_id = manifest.get("contractId")
    consistency = (
        isinstance(contract_id, str)
        and bool(contract_id)
        and contract.get("contractId") == contract_id
        and state.get("contractId") == contract_id
        and manifest.get("status") == state.get("status")
        and ((receipt is None and state.get("receipt") is None) or state.get("receipt") == receipt)
        and (receipt is None or receipt.get("contractId") == contract_id)
    )
    report.check(
        "bundle.consistency",
        consistency,
        "contract, state, receipt, and manifest agree" if consistency else "bundle documents disagree",
    )

    events = _verify_events(
        events_document,
        contract_id if isinstance(contract_id, str) else "",
        report,
    )
    proof_entries: list[dict[str, Any]] = []
    if proof_document is None:
        report.check("ledger.proof", False, "ledger-proof.json is required for offline verification")
    elif isinstance(proof_document, dict):
        proof_entries = _verify_ledger_proof(proof_document, events, manifest, state, report)

    if receipt is None:
        no_receipt_expected = state.get("receipt") is None and manifest.get("receiptSignatureValid") is None
        report.check(
            "receipt.presence",
            no_receipt_expected,
            "no receipt is expected for this contract state"
            if no_receipt_expected
            else "receipt is missing unexpectedly",
            details={"applicable": False},
        )
    elif not isinstance(receipt, dict):
        report.check("receipt.structure", False, "receipt.json must contain an object")
    else:
        receipt_signature = receipt.get("signature")
        unsigned_receipt = {key: value for key, value in receipt.items() if key != "signature"}
        if isinstance(receipt_signature, dict) and receipt_signature.get("algorithm") == "ed25519":
            receipt_valid, receipt_reason = (
                _verify_public_signature(
                    unsigned_receipt,
                    receipt_signature,
                    selected_verifiers,
                    selected_revoked_keys,
                )
                if isinstance(selected_keyring, dict)
                else (False, "public_keyring_unavailable")
            )
        else:
            receipt_valid, receipt_reason = _verify_hmac_signature(unsigned_receipt, receipt_signature, hmac_secret)
        report.check("receipt.signature", receipt_valid, receipt_reason)

        proof_hashes = {item.get("hash") for item in proof_entries}
        anchor_valid = receipt.get("eventsRootHash") in proof_hashes
        receipt_hash = sha256_json(receipt)
        receipt_events = [
            event
            for event in events
            if event.get("type") == "receipt.issued"
            and isinstance(event.get("payload"), dict)
            and event["payload"].get("receiptId") == receipt.get("receiptId")
        ]
        issue_event_valid = any(
            event["payload"].get("receiptHash") == receipt_hash
            and event.get("previousHash") == receipt.get("eventsRootHash")
            for event in receipt_events
        )
        report.check(
            "receipt.ledger_anchor",
            anchor_valid and issue_event_valid,
            "receipt is anchored to the ledger and its issuance event"
            if anchor_valid and issue_event_valid
            else "receipt ledger anchor failed",
        )

        evidence = state.get("evidence") if isinstance(state.get("evidence"), dict) else {}
        criteria = receipt.get("criteria")
        criteria_valid = isinstance(criteria, list)
        for criterion in criteria if isinstance(criteria, list) else []:
            if not isinstance(criterion, dict):
                criteria_valid = False
                continue
            record = evidence.get(criterion.get("id"))
            if (
                not isinstance(record, dict)
                or record.get("verified") != criterion.get("verified")
                or record.get("evidenceHash") != criterion.get("evidenceHash")
                or record.get("source") != criterion.get("source")
            ):
                criteria_valid = False
        report.check(
            "receipt.criteria",
            criteria_valid,
            "receipt criteria match durable evidence"
            if criteria_valid
            else "receipt criteria do not match durable evidence",
        )

    claims_valid = manifest.get("ledgerValid") is True and (
        receipt is None or manifest.get("receiptSignatureValid") is True
    )
    report.check(
        "manifest.export_claims",
        claims_valid,
        "signed export claims report valid ledger and receipt"
        if claims_valid
        else "export-time validity claims failed",
    )
    return report.finish()


def secret_from_environment(name: str = "PROOFLAYER_HMAC_SECRET") -> bytes | None:
    value = os.environ.get(name)
    return value.encode("utf-8") if value else None


def write_verification_report(report: dict[str, Any], path: str | Path) -> Path:
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(deepcopy(report), ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return target
