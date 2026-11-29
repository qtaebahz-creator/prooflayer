from __future__ import annotations

import hashlib
import io
import json
import unittest
import zipfile
from pathlib import Path

from prooflayer.evidence_bundle import build_evidence_bundle
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class EvidenceBundleTests(unittest.TestCase):
    def test_fulfilled_contract_exports_verifiable_secret_free_zip(self) -> None:
        document = json.loads(
            (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
        )
        contract_id = document["contractId"]
        secret = b"evidence-bundle-unit-test-secret"
        gateway = ProofLayerGateway(HMACSigner(secret, "bundle-test-key"))
        gateway.register_contract(document)
        gateway.approve_contract(contract_id, document["issuer"]["id"])
        gateway.activate_contract(contract_id)
        for criterion_id, source in (
            ("ci_tests_passed", "ci"),
            ("pull_request_created", "github"),
            ("protected_files_unchanged", "github"),
        ):
            gateway.record_evidence(
                contract_id,
                criterion_id=criterion_id,
                verified=True,
                source=source,
                evidence={"criterion": criterion_id, "verified": True},
            )
        gateway.fulfill_contract(contract_id)

        bundle = build_evidence_bundle(gateway, contract_id)
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            names = set(archive.namelist())
            self.assertEqual(
                {
                    "README.txt",
                    "contract.json",
                    "events.json",
                    "ledger-proof.json",
                    "manifest.json",
                    "receipt.json",
                    "state.json",
                },
                names,
            )
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual("prooflayer-evidence-bundle/0.3", manifest["format"])
            self.assertTrue(manifest["ledgerValid"])
            self.assertTrue(manifest["receiptSignatureValid"])
            unsigned_manifest = {
                key: value for key, value in manifest.items() if key != "signature"
            }
            self.assertTrue(
                HMACSigner(secret, "bundle-test-key").verify(
                    unsigned_manifest,
                    manifest["signature"],
                )
            )
            for filename, metadata in manifest["files"].items():
                self.assertEqual(
                    metadata["sha256"],
                    hashlib.sha256(archive.read(filename)).hexdigest(),
                )
            combined = b"".join(archive.read(name) for name in names)
            self.assertNotIn(secret, combined)


if __name__ == "__main__":
    unittest.main()
