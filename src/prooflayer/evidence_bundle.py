from __future__ import annotations

import hashlib
import io
import json
import zipfile
from typing import Any

from .gateway import ProofLayerGateway
from .models import iso_now


def _json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
    ).encode("utf-8")


def build_evidence_bundle(gateway: ProofLayerGateway, contract_id: str) -> bytes:
    """Export a portable, secret-free evidence bundle for one contract."""
    state = gateway.get_state(contract_id)
    receipt = state.get("receipt")
    ledger_events = gateway.ledger.export()
    files: dict[str, bytes] = {
        "contract.json": _json_bytes(gateway.get_contract_document(contract_id)),
        "state.json": _json_bytes(state),
        "events.json": _json_bytes({"events": gateway.get_events(contract_id)}),
        "ledger-proof.json": _json_bytes(
            {
                "events": [
                    {
                        "sequence": event["sequence"],
                        "previousHash": event["previousHash"],
                        "hash": event["hash"],
                    }
                    for event in ledger_events
                ]
            }
        ),
        "README.txt": (
            "ProofLayer evidence bundle\n"
            "==========================\n\n"
            "This archive contains a contract, its durable state, tamper-evident "
            "events, a privacy-preserving global hash-chain proof, and the signed "
            "receipt when one has been issued. It contains "
            "no GitHub private key, admin token, or receipt-signing secret. Verify "
            "the signed manifest and each file before relying on the archive.\n"
        ).encode("utf-8"),
    }
    if isinstance(receipt, dict):
        files["receipt.json"] = _json_bytes(receipt)

    public_keyring = getattr(gateway.signer, "public_keyring", None)
    public_verification = (
        isinstance(public_keyring, dict)
        and getattr(gateway.signer, "algorithm", "") == "ed25519"
    )
    if public_verification:
        files["public-keys.json"] = _json_bytes(public_keyring)

    public_bundle_format = (
        "prooflayer-evidence-bundle/0.6"
        if public_verification
        and public_keyring.get("format") == "prooflayer-public-keyring/0.2"
        else "prooflayer-evidence-bundle/0.5"
    )

    unsigned_manifest = {
        "format": (
            public_bundle_format
            if public_verification
            else "prooflayer-evidence-bundle/0.3"
        ),
        "contractId": contract_id,
        "exportedAt": iso_now(),
        "status": state["status"],
        "ledgerValid": bool(gateway.ledger.verify()),
        "ledgerRootHash": gateway.ledger.root_hash,
        "ledgerEventCount": len(ledger_events),
        "receiptSignatureValid": (
            gateway.verify_receipt(receipt) if isinstance(receipt, dict) else None
        ),
        "delegation": state.get("delegation", {}),
        "authority": state.get("authority", {}),
        "recovery": {
            "strategy": state.get("recovery", {}).get("strategy", "none"),
            "actionCount": len(state.get("recovery", {}).get("actions", [])),
        },
        "verification": (
            {
                "algorithm": "ed25519",
                "activeKeyId": public_keyring.get("activeKeyId"),
                "publicKeyring": "public-keys.json",
                "publicKeyringFormat": public_keyring.get("format"),
                "revocationPolicy": "hard-fail-closed",
                "revocationCount": len(public_keyring.get("revocations", [])),
            }
            if public_verification
            else {"algorithm": "hmac-sha256", "legacy": True}
        ),
        "files": {
            name: {
                "sha256": hashlib.sha256(content).hexdigest(),
                "sizeBytes": len(content),
            }
            for name, content in sorted(files.items())
        },
    }
    manifest = {
        **unsigned_manifest,
        "signature": gateway.signer.sign(unsigned_manifest),
    }
    files["manifest.json"] = _json_bytes(manifest)

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in sorted(files.items()):
            archive.writestr(name, content)
    return output.getvalue()
