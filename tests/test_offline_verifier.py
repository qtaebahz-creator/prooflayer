from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

from prooflayer.evidence_bundle import build_evidence_bundle
from prooflayer.gateway import ProofLayerGateway
from prooflayer.offline_verifier import verify_evidence_bundle
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


def _fulfilled_bundle() -> tuple[bytes, bytes]:
    document = json.loads(
        (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
    )
    secret = b"offline-verifier-unit-test-secret"
    gateway = ProofLayerGateway(HMACSigner(secret, "offline-test-key"))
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
    return build_evidence_bundle(gateway, contract_id), secret


def _rewrite_bundle(bundle: bytes, name: str, content: bytes | None) -> bytes:
    with zipfile.ZipFile(io.BytesIO(bundle)) as source:
        files = {item.filename: source.read(item) for item in source.infolist()}
    if content is None:
        files.pop(name)
    else:
        files[name] = content
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for filename, value in sorted(files.items()):
            target.writestr(filename, value)
    return output.getvalue()


class OfflineVerifierTests(unittest.TestCase):
    def _verify(self, bundle: bytes, secret: bytes | None) -> dict:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bundle.zip"
            path.write_bytes(bundle)
            return verify_evidence_bundle(path, hmac_secret=secret)

    def test_valid_bundle_passes_every_check(self) -> None:
        bundle, secret = _fulfilled_bundle()
        report = self._verify(bundle, secret)
        self.assertEqual("PASS", report["result"])
        self.assertTrue(report["checks"])
        self.assertTrue(all(item["status"] == "pass" for item in report["checks"]))

    def test_secret_is_required_for_signed_bundle(self) -> None:
        bundle, _secret = _fulfilled_bundle()
        report = self._verify(bundle, None)
        self.assertEqual("FAIL", report["result"])
        failures = {item["id"] for item in report["checks"] if item["status"] == "fail"}
        self.assertIn("manifest.signature", failures)
        self.assertIn("receipt.signature", failures)

    def test_each_manifest_payload_detects_tampering(self) -> None:
        bundle, secret = _fulfilled_bundle()
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            payload_names = sorted(json.loads(archive.read("manifest.json"))["files"])
        for name in payload_names:
            with self.subTest(name=name):
                tampered = _rewrite_bundle(bundle, name, b"tampered")
                report = self._verify(tampered, secret)
                self.assertEqual("FAIL", report["result"])
                check = next(item for item in report["checks"] if item["id"] == f"file.{name}")
                self.assertEqual("fail", check["status"])

    def test_manifest_tampering_breaks_attestation(self) -> None:
        bundle, secret = _fulfilled_bundle()
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        manifest["status"] = "failed"
        tampered = _rewrite_bundle(
            bundle,
            "manifest.json",
            json.dumps(manifest, sort_keys=True).encode("utf-8"),
        )
        report = self._verify(tampered, secret)
        self.assertEqual("FAIL", report["result"])
        check = next(item for item in report["checks"] if item["id"] == "manifest.signature")
        self.assertEqual("fail", check["status"])

    def test_missing_payload_is_detected(self) -> None:
        bundle, secret = _fulfilled_bundle()
        report = self._verify(_rewrite_bundle(bundle, "state.json", None), secret)
        self.assertEqual("FAIL", report["result"])
        failures = {item["id"] for item in report["checks"] if item["status"] == "fail"}
        self.assertIn("manifest.files", failures)
        self.assertIn("file.state.json", failures)

    def test_path_traversal_archive_is_rejected_before_extraction(self) -> None:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr("../manifest.json", "{}")
        report = self._verify(output.getvalue(), b"offline-verifier-unit-test-secret")
        self.assertEqual("FAIL", report["result"])
        self.assertEqual("bundle.safety", report["checks"][-1]["id"])

    def test_duplicate_archive_names_are_rejected(self) -> None:
        output = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(output, "w") as archive:
                archive.writestr("manifest.json", "{}")
                archive.writestr("manifest.json", "{}")
        report = self._verify(output.getvalue(), b"offline-verifier-unit-test-secret")
        self.assertEqual("FAIL", report["result"])
        self.assertEqual("bundle.safety", report["checks"][-1]["id"])

    def test_cli_writes_pass_report_and_returns_zero(self) -> None:
        bundle, secret = _fulfilled_bundle()
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "bundle.zip"
            report_path = Path(directory) / "verification.json"
            bundle_path.write_bytes(bundle)
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(ROOT / "src")
            environment["PROOFLAYER_HMAC_SECRET"] = secret.decode("utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "prooflayer",
                    "verify-bundle",
                    str(bundle_path),
                    "--report",
                    str(report_path),
                ],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
            self.assertIn("Result: PASS", completed.stdout)
            self.assertEqual("PASS", json.loads(report_path.read_text())["result"])

    def test_cli_returns_two_for_tampered_bundle(self) -> None:
        bundle, secret = _fulfilled_bundle()
        tampered = _rewrite_bundle(bundle, "README.txt", b"tampered")
        with tempfile.TemporaryDirectory() as directory:
            bundle_path = Path(directory) / "tampered.zip"
            bundle_path.write_bytes(tampered)
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(ROOT / "src")
            environment["PROOFLAYER_HMAC_SECRET"] = secret.decode("utf-8")
            completed = subprocess.run(
                [sys.executable, "-m", "prooflayer", "verify-bundle", str(bundle_path)],
                cwd=ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(2, completed.returncode)
            self.assertIn("Result: FAIL", completed.stdout)


if __name__ == "__main__":
    unittest.main()
