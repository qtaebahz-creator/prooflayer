from __future__ import annotations

import io
import json
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.evidence_bundle import build_evidence_bundle
from prooflayer.gateway import ProofLayerGateway
from prooflayer.keyring import (
    initialize_keyring,
    load_composite_signer,
    load_public_keyring,
    rotate_keyring,
)
from prooflayer.offline_verifier import verify_evidence_bundle
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]
LEGACY_SECRET = b"prooflayer-v05-legacy-verification-secret"


def _fulfilled_public_bundle(directory: Path) -> tuple[bytes, Path, Path]:
    private_key = directory / "receipt-private-key.pem"
    public_keyring = directory / "receipt-public-keyring.json"
    initialize_keyring(private_key, public_keyring)
    signer = load_composite_signer(
        private_key,
        public_keyring,
        legacy_hmac_secret=LEGACY_SECRET,
    )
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
    return build_evidence_bundle(gateway, contract_id), private_key, public_keyring


def _write_bundle(directory: Path, bundle: bytes, name: str = "bundle.zip") -> Path:
    path = directory / name
    path.write_bytes(bundle)
    return path


def _rewrite_bundle(bundle: bytes, name: str, content: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(bundle)) as source:
        files = {item.filename: source.read(item) for item in source.infolist()}
    files[name] = content
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for filename, value in sorted(files.items()):
            target.writestr(filename, value)
    return output.getvalue()


class PublicSigningTests(unittest.TestCase):
    def test_key_initialization_separates_private_and_public_material(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            private_key = directory / "private.pem"
            public_keyring = directory / "public.json"
            status = initialize_keyring(private_key, public_keyring)
            public_text = public_keyring.read_text(encoding="utf-8")
            self.assertTrue(status["valid"])
            self.assertEqual(1, status["keyCount"])
            self.assertIn("BEGIN PRIVATE KEY", private_key.read_text(encoding="ascii"))
            self.assertNotIn("PRIVATE", public_text.upper())
            self.assertNotIn("HMAC", public_text.upper())
            composite = load_composite_signer(
                private_key,
                public_keyring,
                legacy_hmac_secret=LEGACY_SECRET,
            )
            legacy_payload = {"receiptId": "legacy-v04"}
            legacy_signature = HMACSigner(
                LEGACY_SECRET,
                "pilot-receipt-key",
            ).sign(legacy_payload)
            self.assertTrue(composite.verify(legacy_payload, legacy_signature))

    def test_public_bundle_verifies_without_shared_secret(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            bundle, _private_key, _public_keyring = _fulfilled_public_bundle(directory)
            with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
                self.assertIn("public-keys.json", archive.namelist())
                manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual("prooflayer-evidence-bundle/0.6", manifest["format"])
            self.assertEqual("ed25519", manifest["signature"]["algorithm"])
            report = verify_evidence_bundle(_write_bundle(directory, bundle))
            self.assertEqual("PASS", report["result"])
            self.assertEqual("embedded-self-asserted", report["trustLevel"])

    def test_pinned_public_keyring_upgrades_trust_level(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            bundle, _private_key, public_keyring = _fulfilled_public_bundle(directory)
            report = verify_evidence_bundle(
                _write_bundle(directory, bundle),
                public_keyring=public_keyring,
            )
            self.assertEqual("PASS", report["result"])
            self.assertEqual("pinned-public-keyring", report["trustLevel"])

    def test_wrong_pinned_keyring_fails_closed_without_embedded_fallback(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            bundle, _private_key, _public_keyring = _fulfilled_public_bundle(directory)
            other = directory / "other"
            other.mkdir()
            other_private = other / "private.pem"
            other_public = other / "public.json"
            initialize_keyring(other_private, other_public)
            report = verify_evidence_bundle(
                _write_bundle(directory, bundle),
                public_keyring=other_public,
            )
            self.assertEqual("FAIL", report["result"])
            failure_ids = {
                item["id"] for item in report["checks"] if item["status"] == "fail"
            }
            self.assertIn("manifest.signature", failure_ids)
            self.assertIn("receipt.signature", failure_ids)

    def test_rotation_is_dual_signed_and_preserves_old_verification(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            private_key = directory / "private.pem"
            public_keyring = directory / "public.json"
            archive = directory / "retired"
            initialize_keyring(private_key, public_keyring)
            old_signer = load_composite_signer(private_key, public_keyring)
            payload = {"contractId": "rotation-test", "result": "fulfilled"}
            old_signature = old_signer.sign(payload)
            old_key_id = old_signature["keyId"]
            status = rotate_keyring(private_key, public_keyring, archive)
            document = load_public_keyring(public_keyring)
            new_signer = load_composite_signer(private_key, public_keyring)
            self.assertEqual(1, status["rotationCount"])
            self.assertNotEqual(old_key_id, status["activeKeyId"])
            self.assertTrue(new_signer.verify(payload, old_signature))
            self.assertTrue(new_signer.verify(payload, new_signer.sign(payload)))
            self.assertTrue((archive / f"{old_key_id}.pem").is_file())
            self.assertIn("oldSignature", document["rotations"][0])
            self.assertIn("newSignature", document["rotations"][0])

    def test_tampered_public_bundle_is_rejected(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            bundle, _private_key, public_keyring = _fulfilled_public_bundle(directory)
            tampered = _rewrite_bundle(bundle, "README.txt", b"tampered")
            report = verify_evidence_bundle(
                _write_bundle(directory, tampered, "tampered.zip"),
                public_keyring=public_keyring,
            )
            self.assertEqual("FAIL", report["result"])
            check = next(
                item for item in report["checks"] if item["id"] == "file.README.txt"
            )
            self.assertEqual("fail", check["status"])

    def test_dashboard_serves_only_public_verification_material(self) -> None:
        with TemporaryDirectory() as directory_name:
            directory = Path(directory_name)
            private_key = directory / "private.pem"
            public_keyring_path = directory / "public.json"
            initialize_keyring(private_key, public_keyring_path)
            document = load_public_keyring(public_keyring_path)
            signer = load_composite_signer(private_key, public_keyring_path)
            server = ProofLayerHTTPServer(
                ("127.0.0.1", 0),
                ProofLayerGateway(signer),
                admin_token="public-verification-admin-token",
                public_keyring=document,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{server.server_address[1]}"
                request = urllib.request.Request(
                    f"{base}/ui/public-keyring.json",
                    headers={"X-ProofLayer-Admin-Token": "public-verification-admin-token"},
                )
                with urllib.request.urlopen(request, timeout=2) as response:
                    body = response.read()
                    self.assertIn("attachment", response.headers["Content-Disposition"])
                self.assertEqual(document, json.loads(body))
                self.assertNotIn(b"PRIVATE", body.upper())
                self.assertNotIn(LEGACY_SECRET, body)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_windows_rotation_and_upgrade_scripts_are_operator_gated(self) -> None:
        rotation = (ROOT / "scripts" / "rotate-receipt-key.ps1").read_text(encoding="utf-8")
        upgrade = (ROOT / "scripts" / "upgrade-control-center.ps1").read_text(encoding="utf-8")
        verifier = (ROOT / "scripts" / "verify-evidence-bundle.ps1").read_text(encoding="utf-8")
        self.assertIn("ConfirmRotation", rotation)
        self.assertIn("key-rotate", rotation)
        self.assertIn("@(8080, 8081, 8082)", rotation)
        self.assertIn("blocked while a ProofLayer port is busy", rotation)
        self.assertIn("key-init", upgrade)
        self.assertIn("prooflayer-pre-v060", upgrade)
        self.assertIn("--public-keyring", verifier)


if __name__ == "__main__":
    unittest.main()
