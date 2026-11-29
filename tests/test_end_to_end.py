from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from prooflayer.gateway import ProofLayerGateway
from prooflayer.github_mcp import GitHubMCPHTTPServer, GitHubMCPService
from prooflayer.mcp import (
    HTTPMCPUpstream,
    MCP_VERSION,
    MCPProxy,
    MCPProxyHTTPServer,
)
from prooflayer.signing import HMACSigner


ROOT = Path(__file__).resolve().parents[1]


class FakeGitHubClient:
    def get_issue(self, repository: str, number: int) -> dict[str, Any]:
        return {"repository": repository, "number": number, "title": "End-to-end issue"}


class EndToEndProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        document = json.loads((ROOT / "examples" / "coding-contract.json").read_text())
        self.document = document
        self.gateway = ProofLayerGateway(HMACSigner(b"end-to-end-test-secret"))
        self.gateway.register_contract(document)
        self.gateway.approve_contract(document["contractId"], document["issuer"]["id"])
        self.gateway.activate_contract(document["contractId"])

        github_service = GitHubMCPService(FakeGitHubClient())  # type: ignore[arg-type]
        self.github_server = GitHubMCPHTTPServer(("127.0.0.1", 0), github_service)
        github_port = self.github_server.server_address[1]
        upstream = HTTPMCPUpstream(f"http://127.0.0.1:{github_port}/mcp")
        self.proxy_server = MCPProxyHTTPServer(
            ("127.0.0.1", 0),
            MCPProxy(self.gateway, upstream),
        )
        self.threads = [
            threading.Thread(target=self.github_server.serve_forever, daemon=True),
            threading.Thread(target=self.proxy_server.serve_forever, daemon=True),
        ]
        for thread in self.threads:
            thread.start()
        self.proxy_url = f"http://127.0.0.1:{self.proxy_server.server_address[1]}/mcp"

    def tearDown(self) -> None:
        for server in (self.proxy_server, self.github_server):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=2)

    def test_allowed_read_crosses_both_http_boundaries(self) -> None:
        response = self._call(
            "github.read_issue",
            {"repository": "example/project", "number": 73},
        )
        structured = response["result"]["structuredContent"]
        self.assertEqual("End-to-end issue", structured["title"])
        self.assertEqual(1, self.gateway.get_state(self.document["contractId"])["toolCalls"])

    def test_pull_request_stops_before_github(self) -> None:
        response = self._call(
            "github.create_pull_request",
            {
                "repository": "example/project",
                "title": "Fix issue 73",
                "head": "fix-73",
                "base": "main",
            },
        )
        self.assertEqual("input_required", response["result"]["resultType"])
        pending = self.gateway.get_state(self.document["contractId"])["pendingApprovals"]
        self.assertEqual("github.create_pull_request", pending[0]["action"])

    def _call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        request = urllib.request.Request(
            self.proxy_url,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "MCP-Protocol-Version": MCP_VERSION,
                "Mcp-Method": "tools/call",
                "Mcp-Name": name,
                "ProofLayer-Contract-Id": self.document["contractId"],
            },
        )
        with urllib.request.urlopen(request, timeout=3) as response:
            return json.loads(response.read())


if __name__ == "__main__":
    unittest.main()

