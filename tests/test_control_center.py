from __future__ import annotations

import http.cookiejar
import io
import json
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from copy import deepcopy
from pathlib import Path

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class FakeStorageManager:
    def status(self) -> dict:
        return {
            "mode": "sqlite",
            "databasePath": "test.db",
            "databaseSizeBytes": 4096,
            "backupDirectory": "backups",
            "backupCount": 1,
            "lastBackupAt": "2026-08-24T12:00:00Z",
            "restoreStaged": False,
            "recoveredContracts": 1,
            "integrity": {"ok": True},
        }

    def create_backup(self) -> dict:
        return {"created": True, "backupPath": "backups/test.db"}

    def integrity_check(self) -> dict:
        return {"ok": True}

    def stage_latest_restore(self) -> dict:
        return {"staged": True, "restartRequired": True}


class ControlCenterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads(
            (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
        )
        self.gateway = ProofLayerGateway(HMACSigner(b"control-center-test-secret"))
        self.gateway.register_contract(self.document)
        self.admin_token = "control-center-admin-token"
        self.server = ProofLayerHTTPServer(
            ("127.0.0.1", 0),
            self.gateway,
            admin_token=self.admin_token,
            storage_info={
                "mode": "sqlite",
                "databasePath": "test.db",
                "recoveredContracts": 1,
            },
            storage_manager=FakeStorageManager(),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_session_login_dashboard_and_lifecycle_controls(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.opener.open(f"{self.base}/ui", timeout=2)
        self.assertEqual(401, context.exception.code)
        self.assertIn("Unlock Control Center", context.exception.read().decode("utf-8"))

        login = urllib.request.Request(
            f"{self.base}/ui/login",
            data=urllib.parse.urlencode({"token": self.admin_token}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(login, timeout=2) as response:
            dashboard = response.read().decode("utf-8")
        self.assertIn("Execution accountability at a glance", dashboard)
        self.assertIn("Durable SQLite", dashboard)
        self.assertIn("1 contract(s) recovered at startup", dashboard)
        self.assertIn(self.document["contractId"], dashboard)

        contract_id = self.document["contractId"]
        approve = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/approve-contract",
            data=urllib.parse.urlencode({"actorId": self.document["issuer"]["id"]}).encode(
                "utf-8"
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(approve, timeout=2) as response:
            self.assertIn("Contract approved", response.read().decode("utf-8"))

        activate = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/activate",
            data=b"",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(activate, timeout=2) as response:
            self.assertIn("Enforcement activated", response.read().decode("utf-8"))
        self.assertEqual("active", self.gateway.get_state(contract_id)["status"])
        with self.opener.open(f"{self.base}/ui/contracts/{contract_id}", timeout=2) as response:
            contract_page = response.read().decode("utf-8")
        self.assertIn("Delegation and conserved budget", contract_page)
        self.assertIn("Governed recovery", contract_page)

    def test_storage_actions_and_evidence_bundle_download(self) -> None:
        login = urllib.request.Request(
            f"{self.base}/ui/login",
            data=urllib.parse.urlencode({"token": self.admin_token}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        self.opener.open(login, timeout=2).close()
        for operation, expected in (
            ("check", "Integrity check passed"),
            ("backup", "Backup created"),
            ("restore-latest", "Restore staged"),
        ):
            request = urllib.request.Request(
                f"{self.base}/ui/storage/{operation}",
                data=b"",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            with self.opener.open(request, timeout=2) as response:
                self.assertIn(expected, response.read().decode("utf-8"))

        contract_id = self.document["contractId"]
        self.gateway.approve_contract(contract_id, self.document["issuer"]["id"])
        self.gateway.activate_contract(contract_id)
        for criterion_id, source in (
            ("ci_tests_passed", "ci"),
            ("pull_request_created", "github"),
            ("protected_files_unchanged", "github"),
        ):
            self.gateway.record_evidence(
                contract_id,
                criterion_id=criterion_id,
                verified=True,
                source=source,
                evidence={"verified": True},
            )
        self.gateway.fulfill_contract(contract_id)
        with self.opener.open(
            f"{self.base}/ui/contracts/{contract_id}/evidence-bundle.zip",
            timeout=2,
        ) as response:
            self.assertEqual("application/zip", response.headers.get_content_type())
            with zipfile.ZipFile(io.BytesIO(response.read())) as archive:
                self.assertIn("manifest.json", archive.namelist())

    def test_human_criterion_uses_human_evidence_form_and_can_close(self) -> None:
        document = deepcopy(self.document)
        document["contractId"] = "prooflayer.human.ui-001"
        document["successCriteria"] = [
            {
                "id": "operator_acceptance",
                "type": "human",
                "description": "The issuer accepts the bounded result.",
                "required": True,
                "evidenceFrom": ["human"],
            }
        ]
        document["recovery"] = {"strategy": "none", "actions": []}
        contract_id = document["contractId"]
        self.gateway.register_contract(document)
        self.gateway.approve_contract(contract_id, document["issuer"]["id"])
        self.gateway.activate_contract(contract_id)

        login = urllib.request.Request(
            f"{self.base}/ui/login",
            data=urllib.parse.urlencode({"token": self.admin_token}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        self.opener.open(login, timeout=2).close()
        with self.opener.open(f"{self.base}/ui/contracts/{contract_id}", timeout=2) as response:
            page = response.read().decode("utf-8")
        self.assertIn("Record human acceptance", page)
        self.assertNotIn("Pull request number", page)

        evidence = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/record-human-evidence",
            data=urllib.parse.urlencode(
                {
                    "criterionId": "operator_acceptance",
                    "reviewerId": document["issuer"]["id"],
                    "confirmation": "Reviewed and accepted.",
                    "confirmHumanEvidence": "yes",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(evidence, timeout=2) as response:
            self.assertIn("Human evidence recorded", response.read().decode("utf-8"))
        self.assertTrue(
            self.gateway.get_state(contract_id)["evidence"]["operator_acceptance"]["verified"]
        )
        with self.opener.open(f"{self.base}/ui/contracts/{contract_id}", timeout=2) as response:
            page = response.read().decode("utf-8")
        self.assertIn("Fulfill and issue receipt", page)

    def test_recovery_starts_only_after_read_only_visual_dry_run(self) -> None:
        document = json.loads(
            (ROOT / "examples" / "delegation-parent-contract.json").read_text(
                encoding="utf-8"
            )
        )
        contract_id = document["contractId"]
        self.gateway.register_contract(document)
        self.gateway.approve_contract(contract_id, document["issuer"]["id"])
        self.gateway.activate_contract(contract_id)
        self.gateway.fail_contract(contract_id, "dry-run UI test")

        login = urllib.request.Request(
            f"{self.base}/ui/login",
            data=urllib.parse.urlencode({"token": self.admin_token}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        self.opener.open(login, timeout=2).close()
        with self.opener.open(f"{self.base}/ui/contracts/{contract_id}", timeout=2) as response:
            page = response.read().decode("utf-8")
        self.assertIn("Preview recovery plan", page)

        events_before = self.gateway.get_events(contract_id)
        with self.opener.open(
            f"{self.base}/ui/contracts/{contract_id}/recovery/dry-run", timeout=2
        ) as response:
            preview = response.read().decode("utf-8")
        self.assertIn("Review recovery before it can start", preview)
        self.assertIn("Dry run · no effects", preview)
        self.assertIn("github.delete_created_branch", preview)
        self.assertEqual("failed", self.gateway.get_state(contract_id)["status"])
        self.assertEqual(events_before, self.gateway.get_events(contract_id))

        unconfirmed = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/start-recovery",
            data=urllib.parse.urlencode({"actorId": document["issuer"]["id"]}).encode(
                "utf-8"
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            self.opener.open(unconfirmed, timeout=2)
        self.assertEqual(400, context.exception.code)

        confirmed = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/start-recovery",
            data=urllib.parse.urlencode(
                {
                    "actorId": document["issuer"]["id"],
                    "confirmDryRun": "yes",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(confirmed, timeout=2) as response:
            self.assertIn("Recovery started", response.read().decode("utf-8"))
        self.assertEqual("recovering", self.gateway.get_state(contract_id)["status"])


if __name__ == "__main__":
    unittest.main()
