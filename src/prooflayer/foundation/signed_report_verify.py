"""Opt-in, read-only verification of a *new* signed-integrity report envelope.

Not compatible with missing historical v0.8 report format. The public keyring
must be pinned independently by the operator; never accept it from a report.
"""
from __future__ import annotations

import json
from typing import Any

from ..keyring import public_verifiers
from ..ledger import ZERO_HASH
from .tenant import TenantContext

FORMAT = 'prooflayer-integrity-signed-report/0.2-recovery'


class ReportValidationError(ValueError):
    pass


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for key, value in pairs:
        if key in data:
            raise ReportValidationError('duplicate_json_key')
        data[key] = value
    return data


def parse_report(raw: bytes, *, max_size: int = 16384) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > max_size or not raw:
        raise ReportValidationError('invalid_report_size')
    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ReportValidationError('invalid_number')))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ReportValidationError('invalid_json') from exc
    if not isinstance(doc, dict) or set(doc) != {'format', 'payload', 'signature'}:
        raise ReportValidationError('invalid_envelope')
    return doc


def verify_signed_report(report: dict[str, Any], tenant: TenantContext,
                         pinned_keyring: dict[str, Any]) -> dict[str, Any]:
    """Validate a signature, not a live database chain or report provenance.

    Only a caller-supplied *independently trusted* keyring is accepted.
    Historical signed reports require their original schema and are unsupported.
    """
    if not isinstance(report, dict) or set(report) != {'format', 'payload', 'signature'} or report['format'] != FORMAT:
        raise ReportValidationError('unsupported_report_format')
    payload, signature = report['payload'], report['signature']
    if not isinstance(payload, dict) or set(payload) != {'tenantId', 'checkedEvents', 'rootHash', 'chainStatus'}:
        raise ReportValidationError('invalid_payload')
    if not isinstance(signature, dict) or set(signature) != {'algorithm', 'keyId', 'fingerprint', 'value'}:
        raise ReportValidationError('invalid_signature')
    if payload['tenantId'] != tenant.tenant_id:
        raise ReportValidationError('tenant_mismatch')
    if payload['chainStatus'] != 'verified':
        raise ReportValidationError('unverified_chain_claim')
    count, root = payload['checkedEvents'], payload['rootHash']
    if type(count) is not int or not 0 <= count <= 10000 or not isinstance(root, str) or len(root) != 64:
        raise ReportValidationError('invalid_chain_metadata')
    if any(c not in '0123456789abcdef' for c in root) or (count == 0 and root != ZERO_HASH):
        raise ReportValidationError('invalid_root_hash')
    # public_verifiers validates the pinned keyring, including rotation and
    # revocation signatures. Invalid/unavailable trust fails closed.
    try:
        verifiers = public_verifiers(pinned_keyring)
    except (ValueError, TypeError, KeyError) as exc:
        raise ReportValidationError('invalid_pinned_keyring') from exc
    key_id = signature['keyId']
    verifier = verifiers.get(key_id) if isinstance(key_id, str) else None
    if signature['algorithm'] != 'ed25519' or verifier is None or signature['fingerprint'] != verifier.fingerprint:
        raise ReportValidationError('signature_invalid_or_untrusted')
    try:
        valid = verifier.verify(payload, signature)
    except Exception as exc:
        # Malformed base64 and unexpected cryptographic decode failures must
        # not escape into the HTTP handler or appear as verification success.
        raise ReportValidationError('signature_invalid_or_untrusted') from exc
    if not valid:
        raise ReportValidationError('signature_invalid_or_untrusted')
    return {
        'status': 'signature_valid', 'signed': True,
        'tenantId': tenant.tenant_id, 'keyId': key_id,
        'fingerprint': verifier.fingerprint, 'checkedEventsClaim': count,
        'rootHashClaim': root, 'liveChainRechecked': False,
        'trust': 'operator-pinned-public-keyring',
    }
