from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class ApprovalUITests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = json.loads((ROOT / "examples" / "coding-contract.json").read_text())
        self.gateway = ProofLayerGateway(HMACSigner(b"approval-ui-test-secret"))
        self.gateway.register_contract(self.document)
        self.gateway.approve_contract(self.document["contractId"], self.document["issuer"]["id"])
        self.gateway.activate_contract(self.document["contractId"])
        self.gateway.authorize_action(
            self.document["contractId"],
            action="github.create_pull_request",
        )
        self.admin_token = "local-admin-token-value"
        self.server = ProofLayerHTTPServer(
            ("127.0.0.1", 0),
            self.gateway,
            admin_token=self.admin_token,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_page_requires_token_and_records_approval(self) -> None:
        contract_id = self.document["contractId"]
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(f"{self.base}/ui/contracts/{contract_id}", timeout=2)
        self.assertEqual(401, context.exception.code)

        url = f"{self.base}/ui/contracts/{contract_id}?token={urllib.parse.quote(self.admin_token)}"
        with urllib.request.urlopen(url, timeout=2) as response:
            page = response.read().decode("utf-8")
        self.assertIn("github.create_pull_request", page)

        form = urllib.parse.urlencode(
            {
                "action": "github.create_pull_request",
                "role": "repository_owner",
                "approverId": "repo-owner-001",
                "token": self.admin_token,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base}/ui/contracts/{contract_id}/approve-action",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            self.assertIn("Approval recorded", response.read().decode("utf-8"))
        state = self.gateway.get_state(contract_id)
        self.assertEqual([], state["pendingApprovals"])
        allowed = self.gateway.authorize_action(contract_id, action="github.create_pull_request")
        self.assertEqual("allow", allowed["decision"])


if __name__ == "__main__":
    unittest.main()

