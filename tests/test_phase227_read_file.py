"""Phase 227 — github.read_file, found missing during the real-agent pilot.

A real agent cannot update README.md through github.write_file without first
reading the file and its blob SHA. Reading is scoped by the pilot policy to
README.md on main or on the contract's own branches.
"""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path
from typing import Any

from prooflayer.gateway import ProofLayerGateway
from prooflayer.github import GitHubAPIError, GitHubClient, StaticTokenProvider
from prooflayer.github_mcp import TOOLS, GitHubMCPService
from prooflayer.mcp import MCP_VERSION, MCPProxy
from prooflayer.signing import HMACSigner

ROOT = Path(__file__).resolve().parents[1]


class RecordingClient(GitHubClient):
    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__(StaticTokenProvider("test-only-token"))
        self.response = response
        self.requests: list[tuple[str, str]] = []

    def _request(self, method, path, body=None, *, expected=None):  # type: ignore[override]
        self.requests.append((method, path))
        return self.response


def encoded(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class ReadFileClientTests(unittest.TestCase):
    def test_reads_and_decodes_file_with_sha(self):
        client = RecordingClient(
            {"type": "file", "encoding": "base64", "path": "README.md", "sha": "abc123", "content": encoded("teh text\n")}
        )
        result = client.read_file("owner/repo", path="README.md", ref="main")
        self.assertEqual(result, {"path": "README.md", "ref": "main", "sha": "abc123", "content": "teh text\n"})
        self.assertEqual(client.requests, [("GET", "/repos/owner/repo/contents/README.md?ref=main")])

    def test_branch_ref_is_url_encoded(self):
        client = RecordingClient({"type": "file", "encoding": "base64", "path": "README.md", "sha": "s", "content": encoded("x")})
        client.read_file("owner/repo", path="README.md", ref="prooflayer/issue-1-fix")
        self.assertIn("ref=prooflayer%2Fissue-1-fix", client.requests[0][1])

    def test_directory_is_rejected(self):
        client = RecordingClient({"type": "dir"})
        with self.assertRaises(GitHubAPIError):
            client.read_file("owner/repo", path="docs", ref="main")

    def test_non_utf8_is_rejected(self):
        client = RecordingClient(
            {"type": "file", "encoding": "base64", "path": "a.bin", "sha": "s",
             "content": base64.b64encode(b"\xff\xfe").decode("ascii")}
        )
        with self.assertRaises(GitHubAPIError):
            client.read_file("owner/repo", path="a.bin", ref="main")


class ReadFileToolTests(unittest.TestCase):
    def test_tool_is_listed(self):
        self.assertIn("github.read_file", {tool["name"] for tool in TOOLS})

    def test_service_dispatches_read_file(self):
        class Fake:
            def read_file(self, repository, *, path, ref):
                return {"repository": repository, "path": path, "ref": ref}

        service = GitHubMCPService(Fake())  # type: ignore[arg-type]
        name = "github.read_file"
        payload = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": name, "arguments": {"repository": "o/r", "path": "README.md"}}}
        status, response = service.process(
            payload, {"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name}
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["result"]["structuredContent"], {"repository": "o/r", "path": "README.md", "ref": "main"})


class FakeUpstream:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def call(self, payload, headers):
        self.calls.append(payload)
        return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"safe": True}}


class ReadFilePilotScopeTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((ROOT / "examples" / "github-pilot-contract.json").read_text(encoding="utf-8"))
        self.doc["goal"]["input"]["repository"] = "example/pilot"
        self.doc["goal"]["input"]["issueNumber"] = 1
        self.gateway = ProofLayerGateway(HMACSigner(b"safe-test-only-secret"))
        self.gateway.register_contract(self.doc)
        self.gateway.approve_contract(self.doc["contractId"], self.doc["issuer"]["id"])
        self.gateway.activate_contract(self.doc["contractId"])
        self.upstream = FakeUpstream()
        self.proxy = MCPProxy(self.gateway, self.upstream, pilot_scope=True)

    def call(self, args):
        name = "github.read_file"
        return self.proxy.process(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
            {"mcp-protocol-version": MCP_VERSION, "mcp-method": "tools/call", "mcp-name": name,
             "prooflayer-contract-id": self.doc["contractId"]},
        )[1]

    def test_readme_on_main_is_forwarded(self):
        result = self.call({"repository": "example/pilot", "path": "README.md"})
        self.assertTrue(result["result"]["safe"])
        self.assertEqual(len(self.upstream.calls), 1)

    def test_readme_on_contract_branch_is_forwarded(self):
        result = self.call({"repository": "example/pilot", "path": "README.md", "ref": "prooflayer/issue-1-fix"})
        self.assertTrue(result["result"]["safe"])

    def test_other_file_is_denied_without_reaching_github(self):
        for args in (
            {"repository": "example/pilot", "path": ".github/workflows/ci.yml"},
            {"repository": "example/pilot", "path": "README.md", "ref": "secret-branch"},
            {"repository": "example/other", "path": "README.md"},
        ):
            with self.subTest(args=args):
                result = self.call(args)
                self.assertEqual(result["error"]["code"], -32043)
        self.assertEqual(self.upstream.calls, [])

    def test_example_contract_allows_read_file(self):
        self.assertIn("github.read_file", self.doc["permissions"]["allowedTools"])



class DiscoverResultTests(unittest.TestCase):
    """Phase 227: Claude Code reported the server as failed until discover was spec-shaped."""

    def test_discover_matches_mcp_2026_07_28(self):
        service = GitHubMCPService(object())  # type: ignore[arg-type]
        payload = {"jsonrpc": "2.0", "id": "d1", "method": "server/discover", "params": {"_meta": {}}}
        status, response = service.process(
            payload, {"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "server/discover"}
        )
        self.assertEqual(status, 200)
        result = response["result"]
        self.assertEqual(result["resultType"], "complete")
        self.assertEqual(result["supportedVersions"], [MCP_VERSION])
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "prooflayer-github")
        self.assertTrue(result["instructions"])

    def test_tools_list_cache_scope_is_a_valid_value(self):
        service = GitHubMCPService(object())  # type: ignore[arg-type]
        payload = {"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {"_meta": {}}}
        status, response = service.process(payload, {"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": "tools/list"})
        self.assertEqual(status, 200)
        self.assertIn(response["result"]["cacheScope"], {"public", "private"})


if __name__ == "__main__":
    unittest.main()
