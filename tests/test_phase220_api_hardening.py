"""Phase 220 — API hardening for findings F1, F2, F4 and F5 from phase 219.

F1: POST /v1/contracts accepted a contract carrying a secret-looking field.
F2: the secret field marker list missed common credential names.
F4: contract state and events were readable without the admin token.
F5: POST .../actions/authorize ran without the admin token.
F3 (silent deletion of the last SQLite event) stays open and needs control C03.
"""
from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from copy import deepcopy
from pathlib import Path

from prooflayer.api import ProofLayerHTTPServer
from prooflayer.errors import ContractError
from prooflayer.gateway import ProofLayerGateway, _assert_no_embedded_secrets
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]
TOKEN = "phase220-admin-token-value"


def _example() -> dict:
    return json.loads((ROOT / "examples" / "coding-contract.json").read_text(encoding="utf-8"))


class Phase220APIHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gateway = ProofLayerGateway(HMACSigner(b"phase220-test-secret", "phase220-key"))
        self.server = ProofLayerHTTPServer(("127.0.0.1", 0), self.gateway, admin_token=TOKEN)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.document = _example()
        self.contract_id = self.document["contractId"]
        self._call("POST", "/v1/contracts", self.document, token=TOKEN)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _call(self, method: str, path: str, body: dict | None = None, *, token: str = ""):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-ProofLayer-Admin-Token"] = token
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read() or b"{}")

    # F4
    def test_state_requires_admin_token(self) -> None:
        status, payload = self._call("GET", f"/v1/contracts/{self.contract_id}")
        self.assertEqual(401, status)
        self.assertEqual("admin_token_required", payload["error"])
        status, _ = self._call("GET", f"/v1/contracts/{self.contract_id}", token="wrong")
        self.assertEqual(401, status)
        status, payload = self._call("GET", f"/v1/contracts/{self.contract_id}", token=TOKEN)
        self.assertEqual(200, status)
        self.assertEqual(self.contract_id, payload["contractId"])

    def test_events_require_admin_token(self) -> None:
        status, _ = self._call("GET", f"/v1/contracts/{self.contract_id}/events")
        self.assertEqual(401, status)
        status, payload = self._call("GET", f"/v1/contracts/{self.contract_id}/events", token=TOKEN)
        self.assertEqual(200, status)
        self.assertTrue(payload["events"])

    def test_health_stays_public(self) -> None:
        status, payload = self._call("GET", "/health")
        self.assertEqual(200, status)
        self.assertEqual("ok", payload["status"])

    # F5
    def test_authorize_requires_admin_token_and_has_no_side_effect(self) -> None:
        before = deepcopy(self.gateway.get_events(self.contract_id))
        status, payload = self._call(
            "POST",
            f"/v1/contracts/{self.contract_id}/actions/authorize",
            {"action": "repo.write", "arguments": {}, "estimatedCostUsd": 1.0},
        )
        self.assertEqual(401, status)
        self.assertEqual("admin_token_required", payload["error"])
        self.assertEqual(before, self.gateway.get_events(self.contract_id))

    # F1
    def test_api_registration_rejects_embedded_secret(self) -> None:
        document = _example()
        document["contractId"] = self.contract_id + "-secret"
        document["metadata"] = {"apiToken": "should-never-be-stored"}
        status, payload = self._call("POST", "/v1/contracts", document, token=TOKEN)
        self.assertEqual(400, status, payload)
        with self.assertRaises(Exception):
            self.gateway.get_state(document["contractId"])

    def test_gateway_register_contract_rejects_embedded_secret(self) -> None:
        document = _example()
        document["contractId"] = self.contract_id + "-direct"
        document["metadata"] = {"password": "x"}
        with self.assertRaises(ContractError):
            self.gateway.register_contract(document)

    # F2
    def test_extended_secret_markers(self) -> None:
        for key in (
            "apiKey", "api-key", "AWS_ACCESS_KEY", "clientCredential", "passphrase",
            "dbPasswd", "bearer", "sessionCookie", "connectionString",
        ):
            with self.subTest(key=key), self.assertRaises(ContractError):
                _assert_no_embedded_secrets({"nested": [{key: "v"}]})
        for key in ("keyId", "activeKeyId", "publicKey", "description", "maxCostUsd"):
            with self.subTest(key=key):
                _assert_no_embedded_secrets({key: "v"})


if __name__ == "__main__":
    unittest.main()
