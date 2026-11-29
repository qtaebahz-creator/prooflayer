from __future__ import annotations

import unittest
from typing import Any

from prooflayer.github_mcp import GitHubMCPService
from prooflayer.mcp import MCP_VERSION


class FakeClient:
    def __init__(self) -> None:
        self.created: dict[str, Any] | None = None

    def get_issue(self, repository: str, number: int) -> dict[str, Any]:
        return {"repository": repository, "number": number, "title": "Bug"}

    def create_pull_request(self, repository: str, **kwargs: Any) -> dict[str, Any]:
        self.created = {"repository": repository, **kwargs}
        return {"number": 101, "state": "open", "draft": kwargs["draft"]}


def headers(method: str, name: str | None = None) -> dict[str, str]:
    value = {"MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": method}
    if name:
        value["Mcp-Name"] = name
    return value


class GitHubMCPTests(unittest.TestCase):
    def test_tools_are_discoverable(self) -> None:
        service = GitHubMCPService(FakeClient())  # type: ignore[arg-type]
        payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        status, response = service.process(payload, headers("tools/list"))
        self.assertEqual(200, status)
        names = {tool["name"] for tool in response["result"]["tools"]}
        self.assertIn("github.create_pull_request", names)
        self.assertIn("github.delete_created_branch", names)

    def test_pull_request_call_uses_draft_by_default(self) -> None:
        client = FakeClient()
        service = GitHubMCPService(client)  # type: ignore[arg-type]
        name = "github.create_pull_request"
        payload = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": {
                    "repository": "example/project",
                    "title": "Fix issue 73",
                    "head": "fix-73",
                    "base": "main",
                },
            },
        }
        status, response = service.process(payload, headers("tools/call", name))
        self.assertEqual(200, status)
        self.assertFalse(response["result"]["isError"])
        self.assertTrue(client.created["draft"])  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()

