from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any, Mapping

from prooflayer.gateway import ProofLayerGateway
from prooflayer.mcp import MCP_VERSION, MCPProxy
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class FakeUpstream:
    def __init__(self) -> None:
        self.calls: list[tuple[dict[str, Any], Mapping[str, str]]] = []

    def call(
        self,
        payload: dict[str, Any],
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, Any]]:
        self.calls.append((payload, headers))
        return 200, {
            "jsonrpc": "2.0",
            "id": payload.get("id"),
            "result": {"content": [{"type": "text", "text": "upstream-ok"}]},
        }


def active_proxy() -> tuple[MCPProxy, ProofLayerGateway, FakeUpstream, dict[str, Any]]:
    document = json.loads((ROOT / "examples" / "coding-contract.json").read_text())
    gateway = ProofLayerGateway(HMACSigner(b"mcp-unit-test-secret"))
    gateway.register_contract(document)
    gateway.approve_contract(document["contractId"], document["issuer"]["id"])
    gateway.activate_contract(document["contractId"])
    upstream = FakeUpstream()
    return MCPProxy(gateway, upstream), gateway, upstream, document


def tool_call(name: str, request_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"repository": "example/project"}},
    }


def headers(name: str, contract_id: str) -> dict[str, str]:
    return {
        "MCP-Protocol-Version": MCP_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": name,
        "ProofLayer-Contract-Id": contract_id,
    }


class MCPProxyTests(unittest.TestCase):
    def test_allowed_tool_is_forwarded_with_authorization(self) -> None:
        proxy, _, upstream, document = active_proxy()
        status, response = proxy.process(
            tool_call("github.read_issue"),
            headers("github.read_issue", document["contractId"]),
        )
        self.assertEqual(200, status)
        self.assertEqual("upstream-ok", response["result"]["content"][0]["text"])
        self.assertEqual(1, len(upstream.calls))
        forwarded_meta = upstream.calls[0][0]["params"]["_meta"]
        self.assertEqual(document["contractId"], forwarded_meta["org.prooflayer/contractId"])
        self.assertTrue(forwarded_meta["org.prooflayer/authorizationId"].startswith("auth_"))

    def test_approval_stops_forwarding_until_recorded(self) -> None:
        proxy, gateway, upstream, document = active_proxy()
        name = "github.create_pull_request"
        status, response = proxy.process(tool_call(name), headers(name, document["contractId"]))
        self.assertEqual(200, status)
        self.assertEqual("input_required", response["result"]["resultType"])
        self.assertEqual([], upstream.calls)
        state = gateway.get_state(document["contractId"])
        self.assertEqual(name, state["pendingApprovals"][0]["action"])

        gateway.record_approval(
            document["contractId"],
            action=name,
            role="repository_owner",
            approver_id="repo-owner-001",
        )
        _, response = proxy.process(tool_call(name, 2), headers(name, document["contractId"]))
        self.assertIn("result", response)
        self.assertEqual(1, len(upstream.calls))

    def test_denied_tool_never_reaches_upstream(self) -> None:
        proxy, _, upstream, document = active_proxy()
        name = "github.delete_repository"
        _, response = proxy.process(tool_call(name), headers(name, document["contractId"]))
        self.assertEqual(-32043, response["error"]["code"])
        self.assertEqual([], upstream.calls)

    def test_header_body_mismatch_is_rejected(self) -> None:
        proxy, _, upstream, document = active_proxy()
        request_headers = headers("github.read_issue", document["contractId"])
        request_headers["Mcp-Name"] = "github.create_branch"
        status, response = proxy.process(tool_call("github.read_issue"), request_headers)
        self.assertEqual(400, status)
        self.assertEqual(-32602, response["error"]["code"])
        self.assertEqual([], upstream.calls)

    def test_contract_id_mismatch_is_rejected(self) -> None:
        proxy, _, upstream, document = active_proxy()
        payload = tool_call("github.read_issue")
        payload["params"]["_meta"] = {"org.prooflayer/contractId": "different-contract"}
        status, response = proxy.process(
            payload,
            headers("github.read_issue", document["contractId"]),
        )
        self.assertEqual(400, status)
        self.assertEqual(-32041, response["error"]["code"])
        self.assertEqual([], upstream.calls)


if __name__ == "__main__":
    unittest.main()

