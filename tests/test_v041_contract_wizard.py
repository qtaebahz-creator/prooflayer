from __future__ import annotations

import http.cookiejar
import json
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from copy import deepcopy
from pathlib import Path

from prooflayer.api import ProofLayerHTTPServer, _wizard_document
from prooflayer.gateway import ProofLayerGateway


ROOT = Path(__file__).resolve().parents[1]


def load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))


class ContractWizardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gateway = ProofLayerGateway()
        self.parent = load_example("delegation-parent-contract.json")
        self.gateway.register_contract(self.parent)
        self.gateway.approve_contract(
            self.parent["contractId"], self.parent["issuer"]["id"]
        )
        self.gateway.activate_contract(self.parent["contractId"])
        self.admin_token = "v041-wizard-test-token"
        self.server = ProofLayerHTTPServer(
            ("127.0.0.1", 0),
            self.gateway,
            admin_token=self.admin_token,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cookie_jar)
        )
        self._login()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _login(self) -> None:
        request = urllib.request.Request(
            f"{self.base}/ui/login",
            data=urllib.parse.urlencode({"token": self.admin_token}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        self.opener.open(request, timeout=2).close()

    def _post(self, path: str, form: dict[str, str]):
        return self.opener.open(
            urllib.request.Request(
                f"{self.base}{path}",
                data=urllib.parse.urlencode(form).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            ),
            timeout=2,
        )

    def test_guided_builder_previews_then_creates_only_a_draft(self) -> None:
        with self.opener.open(f"{self.base}/ui/contracts/new", timeout=2) as response:
            page = response.read().decode("utf-8")
        self.assertIn("Create or import a governed contract", page)
        self.assertIn(self.parent["contractId"], page)

        form = {
            "source": "builder",
            "contractId": "prooflayer.wizard.root-001",
            "issuerType": "human",
            "issuerId": "repository-owner",
            "goalDescription": "Review one bounded repository question.",
            "allowedTools": "github.read_issue\ngithub.read_file",
            "deniedTools": "github.delete_*",
            "simulateOnlyTools": "",
            "maximumCostUsd": "1.25",
            "maximumToolCalls": "6",
            "maximumDelegationDepth": "0",
            "deadline": "",
            "criterionId": "operator_acceptance",
            "criterionType": "human",
            "criterionDescription": "The repository owner accepts the answer.",
            "parentContractId": "",
            "delegatedBy": "",
        }
        with self._post("/ui/contracts/wizard/preview", form) as response:
            preview = response.read().decode("utf-8")
        self.assertIn("Review before saving", preview)
        self.assertIn("No execution authorized", preview)
        self.assertFalse(self.gateway.has_contract("prooflayer.wizard.root-001"))

        document = _wizard_document(form)
        with self._post(
            "/ui/contracts/wizard/create",
            {
                "document": json.dumps(document),
                "confirmAuthority": "yes",
                "parentContractId": "",
                "delegatedBy": "",
            },
        ) as response:
            created = response.read().decode("utf-8")
        self.assertEqual(201, response.status)
        self.assertIn("Draft contract created", created)
        self.assertEqual(
            "draft", self.gateway.get_state("prooflayer.wizard.root-001")["status"]
        )

    def test_delegated_preview_shows_inherited_denials_and_conserved_parent(self) -> None:
        child = load_example("delegation-child-contract.json")
        child["contractId"] = "prooflayer.wizard.child-001"
        form = {
            "source": "json",
            "document": json.dumps(child),
            "parentContractId": self.parent["contractId"],
            "delegatedBy": self.parent["issuer"]["id"],
        }
        with self._post("/ui/contracts/wizard/preview", form) as response:
            preview = response.read().decode("utf-8")
        self.assertIn(self.parent["contractId"], preview)
        self.assertIn("github.delete_*", preview)

        with self._post(
            "/ui/contracts/wizard/create",
            {
                "document": json.dumps(child),
                "confirmAuthority": "yes",
                "parentContractId": self.parent["contractId"],
                "delegatedBy": self.parent["issuer"]["id"],
            },
        ) as response:
            self.assertEqual(201, response.status)
        state = self.gateway.get_state(child["contractId"])
        self.assertEqual("draft", state["status"])
        self.assertEqual(
            self.parent["contractId"], state["delegation"]["parentContractId"]
        )

    def test_preview_blocks_widened_child_authority(self) -> None:
        child = load_example("delegation-child-contract.json")
        child["contractId"] = "prooflayer.wizard.widened-001"
        child["permissions"]["allowedTools"] = ["github.write_file"]
        with self.assertRaises(urllib.error.HTTPError) as context:
            self._post(
                "/ui/contracts/wizard/preview",
                {
                    "source": "json",
                    "document": json.dumps(child),
                    "parentContractId": self.parent["contractId"],
                    "delegatedBy": self.parent["issuer"]["id"],
                },
            )
        self.assertEqual(400, context.exception.code)
        self.assertIn("widen parent authority", context.exception.read().decode("utf-8"))

    def test_preview_rejects_credential_like_fields(self) -> None:
        document = deepcopy(load_example("coding-contract.json"))
        document["contractId"] = "prooflayer.wizard.secret-001"
        document["metadata"] = {"apiToken": "must-not-be-stored"}
        with self.assertRaises(urllib.error.HTTPError) as context:
            self._post(
                "/ui/contracts/wizard/preview",
                {
                    "source": "json",
                    "document": json.dumps(document),
                    "parentContractId": "",
                    "delegatedBy": "",
                },
            )
        self.assertEqual(400, context.exception.code)
        self.assertIn("looks like a secret field", context.exception.read().decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
