"""Phase 227 — the approval pause must be a valid MCP 2026-07-28 MRTR result.

Accepting the elicitation in the agent never approves anything: ProofLayer
re-checks its own approval record on the retry.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from prooflayer.gateway import ProofLayerGateway
from prooflayer.mcp import MCP_VERSION, MCPProxy
from prooflayer.signing import HMACSigner

ROOT = Path(__file__).resolve().parents[1]
CLAUDE_CODE_CAPS = {"elicitation": {"form": {}, "url": {}}, "roots": {"listChanged": True}}


class Upstream:
    def __init__(self):
        self.calls = []

    def call(self, payload, headers):
        self.calls.append(payload)
        return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [], "isError": False}}


class ApprovalPauseTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((ROOT / "examples" / "github-pilot-contract.json").read_text(encoding="utf-8"))
        self.doc["goal"]["input"]["repository"] = "o/r"
        self.cid = self.doc["contractId"]
        self.gateway = ProofLayerGateway(HMACSigner(b"safe-test-only-secret"))
        self.gateway.register_contract(self.doc)
        self.gateway.approve_contract(self.cid, self.doc["issuer"]["id"])
        self.gateway.activate_contract(self.cid)
        self.upstream = Upstream()
        self.proxy = MCPProxy(self.gateway, self.upstream, pilot_scope=True)

    def create_pr(self, caps=None, request_id=1, extra_params=None):
        name = "github.create_pull_request"
        params = {
            "name": name,
            "arguments": {"repository": "o/r", "title": "Fix", "head": "prooflayer/issue-1-fix", "base": "main"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": MCP_VERSION},
        }
        if caps is not None:
            params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = caps
        params.update(extra_params or {})
        return self.proxy.process(
            {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params},
            {"mcp-protocol-version": MCP_VERSION, "mcp-method": "tools/call", "mcp-name": name,
             "prooflayer-contract-id": self.cid},
        )[1]["result"]

    def test_elicitation_is_a_valid_elicit_request(self):
        result = self.create_pr(CLAUDE_CODE_CAPS)
        self.assertEqual(result["resultType"], "input_required")
        request = result["inputRequests"]["prooflayer_approval"]
        self.assertEqual(request["method"], "elicitation/create")
        self.assertEqual(request["params"]["mode"], "form")
        self.assertEqual(request["params"]["requestedSchema"]["type"], "object")
        self.assertTrue(result["requestState"])

    def test_no_elicitation_for_clients_that_do_not_declare_it(self):
        result = self.create_pr({})
        self.assertEqual(result["resultType"], "input_required")
        self.assertNotIn("inputRequests", result)
        self.assertTrue(result["requestState"])

    def test_accepting_in_the_agent_does_not_approve(self):
        first = self.create_pr(CLAUDE_CODE_CAPS)
        retry = self.create_pr(
            CLAUDE_CODE_CAPS,
            request_id=2,
            extra_params={
                "inputResponses": {"prooflayer_approval": {"action": "accept", "content": {"retry": True}}},
                "requestState": first["requestState"],
            },
        )
        self.assertEqual(retry["resultType"], "input_required")
        self.assertEqual(self.upstream.calls, [])

    def test_retry_after_human_approval_reaches_github(self):
        self.create_pr(CLAUDE_CODE_CAPS)
        self.gateway.record_approval(
            self.cid, action="github.create_pull_request", role="repository_owner", approver_id=self.doc["issuer"]["id"]
        )
        result = self.create_pr(CLAUDE_CODE_CAPS, request_id=2)
        self.assertFalse(result["isError"])
        self.assertEqual(len(self.upstream.calls), 1)


if __name__ == "__main__":
    unittest.main()
