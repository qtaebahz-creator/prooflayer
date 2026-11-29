from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from prooflayer import __version__
from prooflayer.api import ProofLayerHTTPServer
from prooflayer.gateway import ProofLayerGateway
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class APITests(unittest.TestCase):
    def setUp(self) -> None:
        gateway = ProofLayerGateway(HMACSigner(b"api-test-secret-value", "api-test-key"))
        self.gateway = gateway
        self.admin_token = "api-admin-token-value"
        self.server = ProofLayerHTTPServer(
            ("127.0.0.1", 0),
            gateway,
            admin_token=self.admin_token,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_health_and_contract_registration(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/health", timeout=2) as response:
            health = json.loads(response.read())
        self.assertEqual("ok", health["status"])
        self.assertEqual("prooflayer", health["service"])
        self.assertEqual(__version__, health["version"])

        document = json.loads(
            (ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8")
        )
        unauthorized = urllib.request.Request(
            f"{self.base_url}/v1/contracts",
            data=json.dumps(document).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(unauthorized, timeout=2)
        self.assertEqual(401, context.exception.code)

        request = urllib.request.Request(
            f"{self.base_url}/v1/contracts",
            data=json.dumps(document).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-ProofLayer-Admin-Token": self.admin_token,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            state = json.loads(response.read())
        self.assertEqual("draft", state["status"])
        self.assertEqual(document["contractId"], state["contractId"])

    def test_delegation_route_is_admin_protected(self) -> None:
        parent = json.loads(
            (ROOT / "examples" / "delegation-parent-contract.json").read_text(
                encoding="utf-8"
            )
        )
        child = json.loads(
            (ROOT / "examples" / "delegation-child-contract.json").read_text(
                encoding="utf-8"
            )
        )
        self.gateway.register_contract(parent)
        self.gateway.approve_contract(parent["contractId"], parent["issuer"]["id"])
        self.gateway.activate_contract(parent["contractId"])
        payload = json.dumps(
            {"delegatedBy": parent["issuer"]["id"], "contract": child}
        ).encode("utf-8")
        unauthorized = urllib.request.Request(
            f"{self.base_url}/v1/contracts/{parent['contractId']}/delegate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as context:
            urllib.request.urlopen(unauthorized, timeout=2)
        self.assertEqual(401, context.exception.code)
        request = urllib.request.Request(
            f"{self.base_url}/v1/contracts/{parent['contractId']}/delegate",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-ProofLayer-Admin-Token": self.admin_token,
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            state = json.loads(response.read())
        self.assertEqual(parent["contractId"], state["delegation"]["parentContractId"])


if __name__ == "__main__":
    unittest.main()
