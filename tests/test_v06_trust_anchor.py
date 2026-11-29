from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.evidence_bundle import build_evidence_bundle
from prooflayer.gateway import ProofLayerGateway
from prooflayer.keyring import (
    initialize_keyring,
    load_composite_signer,
    load_public_keyring,
    revoke_key,
    rotate_keyring,
)
from prooflayer.offline_verifier import verify_evidence_bundle
from prooflayer.trust import (
    build_trust_anchor,
    load_trust_anchor,
    verify_trust_anchor,
    write_trust_anchor,
)


ROOT = Path(__file__).resolve().parents[1]


def _fulfilled_bundle(directory: Path) -> tuple[Path, Path, Path]:
    private_key = directory / "private.pem"
    public_keyring = directory / "public.json"
    initialize_keyring(private_key, public_keyring)
    signer = load_composite_signer(private_key, public_keyring)
    gateway = ProofLayerGateway(signer)
    document = json.loads(
        (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
    )
    contract_id = document["contractId"]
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
    bundle = directory / "bundle.zip"
    bundle.write_bytes(build_evidence_bundle(gateway, contract_id))
    return bundle, private_key, public_keyring


class TrustAnchorAndRevocationTests(unittest.TestCase):
    def test_exact_trust_anchor_upgrades_verification_trust(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            bundle, _private_key, public_keyring = _fulfilled_bundle(directory)
            anchor_path = directory / "anchor.json"
            anchor = write_trust_anchor(
                load_public_keyring(public_keyring),
                anchor_path,
                trust_domain="example.test",
            )
            report = verify_evidence_bundle(
                bundle,
                public_keyring=public_keyring,
                trust_anchor=anchor_path,
            )
            self.assertEqual("PASS", report["result"])
            self.assertEqual("pinned-trust-anchor", report["trustLevel"])
            self.assertTrue(verify_trust_anchor(load_public_keyring(public_keyring), anchor)[0])
            self.assertEqual(anchor, load_trust_anchor(anchor_path))

    def test_stale_or_tampered_anchor_fails_closed(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            _bundle, private_key, public_keyring = _fulfilled_bundle(directory)
            stale_anchor = build_trust_anchor(load_public_keyring(public_keyring))
            rotate_keyring(private_key, public_keyring, directory / "archive")
            signer = load_composite_signer(private_key, public_keyring)
            gateway = ProofLayerGateway(signer)
            document = json.loads(
                (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
            )
            document["contractId"] = "prooflayer.v06.anchor-mismatch"
            gateway.register_contract(document)
            bundle = directory / "new-bundle.zip"
            bundle.write_bytes(build_evidence_bundle(gateway, document["contractId"]))
            report = verify_evidence_bundle(
                bundle,
                public_keyring=public_keyring,
                trust_anchor=stale_anchor,
            )
            self.assertEqual("FAIL", report["result"])
            self.assertEqual("trust-anchor-rejected", report["trustLevel"])
            failed = {item["id"] for item in report["checks"] if item["status"] == "fail"}
            self.assertIn("trust_anchor.keyring", failed)

            tampered = build_trust_anchor(load_public_keyring(public_keyring))
            tampered["trustDomain"] = "attacker.example"
            invalid = verify_evidence_bundle(
                bundle,
                public_keyring=public_keyring,
                trust_anchor=tampered,
            )
            self.assertEqual("FAIL", invalid["result"])
            self.assertEqual("trust-anchor-rejected", invalid["trustLevel"])

    def test_retired_key_remains_valid_until_hard_revoked(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            old_bundle, private_key, public_keyring = _fulfilled_bundle(directory)
            old_key_id = load_public_keyring(public_keyring)["activeKeyId"]
            rotate_keyring(private_key, public_keyring, directory / "archive")
            rotated_anchor = build_trust_anchor(load_public_keyring(public_keyring))
            before = verify_evidence_bundle(
                old_bundle,
                public_keyring=public_keyring,
                trust_anchor=rotated_anchor,
            )
            self.assertEqual("PASS", before["result"])

            status = revoke_key(
                private_key,
                public_keyring,
                old_key_id,
                "suspected historical key compromise",
            )
            self.assertEqual(old_key_id, status["revokedKeyId"])
            self.assertEqual(1, status["revocationCount"])
            self.assertTrue(status["requiresTrustAnchorRedistribution"])
            revoked_anchor = build_trust_anchor(load_public_keyring(public_keyring))
            after = verify_evidence_bundle(
                old_bundle,
                public_keyring=public_keyring,
                trust_anchor=revoked_anchor,
            )
            self.assertEqual("FAIL", after["result"])
            failure_messages = {
                item["message"] for item in after["checks"] if item["status"] == "fail"
            }
            self.assertIn("signature_key_revoked", failure_messages)

            current_signer = load_composite_signer(private_key, public_keyring)
            current_gateway = ProofLayerGateway(current_signer)
            document = json.loads(
                (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
            )
            document["contractId"] = "prooflayer.v06.post-revocation"
            current_gateway.register_contract(document)
            current_bundle = directory / "post-revocation.zip"
            current_bundle.write_bytes(
                build_evidence_bundle(current_gateway, document["contractId"])
            )
            current = verify_evidence_bundle(
                current_bundle,
                trust_anchor=revoked_anchor,
            )
            self.assertEqual("PASS", current["result"])
            self.assertEqual("pinned-trust-anchor", current["trustLevel"])

    def test_v05_keyring_remains_readable_and_upgrades_on_rotation(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            private_key = directory / "private.pem"
            public_keyring = directory / "public.json"
            initialize_keyring(private_key, public_keyring)
            legacy = json.loads(public_keyring.read_text(encoding="utf-8"))
            legacy["format"] = "prooflayer-public-keyring/0.1"
            legacy.pop("revocations", None)
            public_keyring.write_text(json.dumps(legacy), encoding="utf-8")
            loaded = load_public_keyring(public_keyring)
            self.assertEqual("prooflayer-public-keyring/0.1", loaded["format"])
            self.assertTrue(verify_trust_anchor(loaded, build_trust_anchor(loaded))[0])
            rotate_keyring(private_key, public_keyring, directory / "archive")
            upgraded = load_public_keyring(public_keyring)
            self.assertEqual("prooflayer-public-keyring/0.2", upgraded["format"])
            self.assertEqual([], upgraded["revocations"])

    def test_active_key_and_tampered_revocation_are_rejected(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            _bundle, private_key, public_keyring = _fulfilled_bundle(directory)
            active_key_id = load_public_keyring(public_keyring)["activeKeyId"]
            with self.assertRaisesRegex(ValueError, "active key cannot be revoked"):
                revoke_key(private_key, public_keyring, active_key_id, "compromise")

            rotate_keyring(private_key, public_keyring, directory / "archive")
            revoke_key(private_key, public_keyring, active_key_id, "compromise")
            document = json.loads(public_keyring.read_text(encoding="utf-8"))
            document["revocations"][0]["signature"]["value"] = "invalid"
            public_keyring.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "revocation signature is invalid"):
                load_public_keyring(public_keyring)

    def test_dashboard_serves_secret_free_trust_anchor(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            private_key = directory / "private.pem"
            public_keyring_path = directory / "public.json"
            initialize_keyring(private_key, public_keyring_path)
            keyring = load_public_keyring(public_keyring_path)
            anchor = build_trust_anchor(keyring, trust_domain="dashboard.test")
            signer = load_composite_signer(private_key, public_keyring_path)
            server = ProofLayerHTTPServer(
                ("127.0.0.1", 0),
                ProofLayerGateway(signer),
                admin_token="trust-anchor-admin-token",
                public_keyring=keyring,
                public_trust_anchor=anchor,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}"
                request = urllib.request.Request(
                    f"{base}/ui/trust-anchor.json",
                    headers={"X-ProofLayer-Admin-Token": "trust-anchor-admin-token"},
                )
                with urllib.request.urlopen(request, timeout=2) as response:
                    body = response.read()
                    self.assertIn("attachment", response.headers["Content-Disposition"])
                self.assertEqual(anchor, json.loads(body))
                self.assertNotIn(b"PRIVATE", body.upper())
                self.assertNotIn(b"HMAC", body.upper())

                dashboard_request = urllib.request.Request(
                    f"{base}/ui/",
                    headers={"X-ProofLayer-Admin-Token": "trust-anchor-admin-token"},
                )
                with urllib.request.urlopen(dashboard_request, timeout=2) as response:
                    dashboard = response.read().decode("utf-8")
                self.assertIn("Download trust anchor", dashboard)
                self.assertIn("0</strong> revocation(s)", dashboard)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_windows_security_scripts_are_explicitly_gated(self) -> None:
        revoke_script = (ROOT / "scripts" / "revoke-receipt-key.ps1").read_text(encoding="utf-8")
        export_script = (ROOT / "scripts" / "export-trust-anchor.ps1").read_text(encoding="utf-8")
        verifier_script = (ROOT / "scripts" / "verify-evidence-bundle.ps1").read_text(encoding="utf-8")
        self.assertIn("ConfirmRevocation", revoke_script)
        self.assertIn("key-revoke", revoke_script)
        self.assertIn("blocked while a ProofLayer port is busy", revoke_script)
        self.assertIn("trust-anchor-export", export_script)
        self.assertIn("separate from the evidence bundle", export_script)
        self.assertIn("--trust-anchor", verifier_script)


if __name__ == "__main__":
    unittest.main()
