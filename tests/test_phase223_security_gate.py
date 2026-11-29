"""Phase 223 — gate logic for the refreshed images.

These tests use SYNTHETIC Trivy JSON and fake Docker identities to exercise the decision
logic only. They are not security evidence; real evidence comes from running the gate.
"""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("phase223_security_gate", ROOT / "scripts" / "phase223_security_gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

PROXY_ID = gate.FIXED_IDS["proxy"]
IDS = {
    "prooflayer-phase223-backend:patched-v3": "sha256:" + "b" * 64,
    "prooflayer-phase32-caddy:test": PROXY_ID,
    "prooflayer-phase223-postgres:patched-v3": "sha256:" + "d" * 64,
}
KNOWN = {"VulnerabilityID": gate.phase33.KNOWN_CADDY_CVE, "Severity": "HIGH", "PkgName": "github.com/go-jose/go-jose/v3"}


def _trivy(vulns):
    return {"Results": [{"Target": "synthetic", "Vulnerabilities": vulns}]}


class Phase223GateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.pins = self.dir / "image-pins.json"
        self.reports = self.dir / "reports"
        self.ids = dict(IDS)
        self.findings = {"backend": [], "proxy": [KNOWN], "postgres": [{"VulnerabilityID": "CVE-X", "Severity": "LOW", "PkgName": "p"}]}

    def inspect(self, tag):
        return self.ids[tag]

    def fake_trivy(self, command, check=False):
        tag = command[-1]
        role = next(r for r, t in gate.IMAGES.items() if t == tag)
        Path(command[command.index("--output") + 1]).write_text(json.dumps(_trivy(self.findings[role])))
        return SimpleNamespace(returncode=0)

    def scan(self):
        return gate.scan(inspect=self.inspect, run=self.fake_trivy, report_dir=self.reports, pin_path=self.pins)

    def test_clean_images_pass_disposable_but_never_production(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        result = self.scan()
        self.assertEqual("PASS", result["disposable_rehearsal_gate"], result["blocking_reasons"])
        self.assertEqual("BLOCKED", result["production_gate"])
        self.assertFalse(result["production_ready"])
        self.assertTrue((self.reports / "phase223-decision.json").is_file())

    def test_missing_pins_block(self) -> None:
        result = self.scan()
        self.assertEqual("BLOCKED", result["disposable_rehearsal_gate"])
        self.assertTrue(any("pin" in reason for reason in result["blocking_reasons"]))

    def test_rebuilt_image_after_pin_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        self.ids["prooflayer-phase223-postgres:patched-v3"] = "sha256:" + "e" * 64
        result = self.scan()
        self.assertEqual("BLOCKED", result["disposable_rehearsal_gate"])
        self.assertTrue(any("identity changed" in reason for reason in result["blocking_reasons"]))

    def test_changed_proxy_identity_refused_at_pin_time(self) -> None:
        self.ids["prooflayer-phase32-caddy:test"] = "sha256:" + "f" * 64
        with self.assertRaises(RuntimeError):
            gate.pin(inspect=self.inspect, path=self.pins)

    def test_pin_never_overwrites(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        with self.assertRaises(RuntimeError):
            gate.pin(inspect=self.inspect, path=self.pins)

    def test_tampered_pin_file_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        document = json.loads(self.pins.read_text())
        document["images"]["proxy"]["local_image_id"] = "sha256:" + "0" * 64
        self.pins.write_text(json.dumps(document))
        self.assertEqual("BLOCKED", self.scan()["disposable_rehearsal_gate"])

    def test_postgres_high_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        self.findings["postgres"] = [{"VulnerabilityID": "CVE-Y", "Severity": "HIGH", "PkgName": "krb5-libs"}]
        self.assertEqual("BLOCKED", self.scan()["disposable_rehearsal_gate"])

    def test_any_backend_finding_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        self.findings["backend"] = [{"VulnerabilityID": "CVE-Z", "Severity": "LOW", "PkgName": "zlib"}]
        self.assertEqual("BLOCKED", self.scan()["disposable_rehearsal_gate"])

    def test_extra_proxy_high_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        self.findings["proxy"] = [KNOWN, {"VulnerabilityID": "CVE-W", "Severity": "HIGH", "PkgName": "x"}]
        self.assertEqual("BLOCKED", self.scan()["disposable_rehearsal_gate"])

    def test_failed_trivy_blocks(self) -> None:
        gate.pin(inspect=self.inspect, path=self.pins)
        result = gate.scan(inspect=self.inspect, run=lambda *a, **k: SimpleNamespace(returncode=1),
                           report_dir=self.reports, pin_path=self.pins)
        self.assertEqual("BLOCKED", result["disposable_rehearsal_gate"])

    def test_historical_tags_are_not_targets(self) -> None:
        self.assertNotIn("prooflayer-phase32-backend:local", gate.IMAGES.values())
        self.assertNotIn("prooflayer-phase32-postgres:test", gate.IMAGES.values())


if __name__ == "__main__":
    unittest.main()
