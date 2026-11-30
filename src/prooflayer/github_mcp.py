from __future__ import annotations

import json
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping

from .github import GitHubAPIError, GitHubClient
from .mcp import MCP_VERSION


SERVER_INSTRUCTIONS = (
    "Every call goes through a ProofLayer execution contract. Calls outside the "
    "contract are denied before they reach GitHub. Some calls need a human "
    "approval first: when a result says input is required, stop and wait for the "
    "human to approve in ProofLayer, then retry the same call."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "github.read_issue",
        "description": "Read one GitHub issue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string", "description": "owner/name"},
                "number": {"type": "integer", "minimum": 1},
            },
            "required": ["repository", "number"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.create_branch",
        "description": "Create a branch from an existing branch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "branch": {"type": "string"},
                "fromBranch": {"type": "string", "default": "main"},
            },
            "required": ["repository", "branch"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.read_file",
        "description": "Read a UTF-8 text file from a branch. Returns its content and the sha needed by github.write_file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string", "description": "owner/name"},
                "path": {"type": "string"},
                "ref": {"type": "string", "default": "main"},
            },
            "required": ["repository", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.write_file",
        "description": "Create or update a UTF-8 text file on a branch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "path": {"type": "string"},
                "branch": {"type": "string"},
                "message": {"type": "string"},
                "content": {"type": "string"},
                "sha": {"type": "string"},
            },
            "required": ["repository", "path", "branch", "message", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.create_pull_request",
        "description": "Create a draft pull request. ProofLayer approval is normally required.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "title": {"type": "string"},
                "head": {"type": "string"},
                "base": {"type": "string"},
                "body": {"type": "string", "default": ""},
                "draft": {"type": "boolean", "default": True},
            },
            "required": ["repository", "title", "head", "base"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.get_pull_request",
        "description": "Read a pull request and its current state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "number": {"type": "integer", "minimum": 1},
            },
            "required": ["repository", "number"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.close_pull_request",
        "description": "Close a pull request as a recovery action.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "number": {"type": "integer", "minimum": 1},
            },
            "required": ["repository", "number"],
            "additionalProperties": False,
        },
    },
    {
        "name": "github.delete_created_branch",
        "description": "Delete a branch created by the contracted workflow.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {"type": "string"},
                "branch": {"type": "string"},
            },
            "required": ["repository", "branch"],
            "additionalProperties": False,
        },
    },
]


class GitHubMCPService:
    def __init__(self, client: GitHubClient) -> None:
        self.client = client

    def process(
        self,
        payload: dict[str, Any],
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, Any]]:
        normalized = {key.lower(): value for key, value in headers.items()}
        request_id = payload.get("id")
        try:
            self._validate(payload, normalized)
            method = payload["method"]
            if method == "server/discover":
                # MCP 2026-07-28 DiscoverResult. Found with Claude Code (Phase 227):
                # a result without supportedVersions is rejected and the server
                # is reported as failed.
                return HTTPStatus.OK.value, {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "complete",
                        "supportedVersions": [MCP_VERSION],
                        "capabilities": {"tools": {}},
                        "_meta": {
                            "io.modelcontextprotocol/serverInfo": {
                                "name": "prooflayer-github",
                                "version": "0.3.1-alpha.1",
                            }
                        },
                        "instructions": SERVER_INSTRUCTIONS,
                        # Kept for clients written against the earlier draft shape.
                        "protocolVersion": MCP_VERSION,
                        "serverInfo": {"name": "prooflayer-github", "version": "0.3.1-alpha.1"},
                    },
                }
            if method == "tools/list":
                return HTTPStatus.OK.value, {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "tools": TOOLS,
                        "ttlMs": 300000,
                        # MCP 2026-07-28 allows only "public" or "private" (Phase 227,
                        # found when Claude Code rejected "global").
                        "cacheScope": "private",
                    },
                }
            if method != "tools/call":
                return self._error(request_id, -32601, "method not found")

            params = payload["params"]
            result = self._dispatch(params["name"], params.get("arguments", {}))
            return HTTPStatus.OK.value, {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(result, ensure_ascii=False, sort_keys=True),
                        }
                    ],
                    "structuredContent": result,
                    "isError": False,
                },
            }
        except (ValueError, KeyError, TypeError) as exc:
            return self._error(request_id, -32602, str(exc))
        except GitHubAPIError as exc:
            return HTTPStatus.OK.value, {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [{"type": "text", "text": str(exc)}],
                    "structuredContent": {"status": exc.status, "message": exc.message},
                    "isError": True,
                },
            }
        except ConnectionError as exc:
            return self._error(request_id, -32050, str(exc))

    def _dispatch(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        repository = _required_string(arguments, "repository")
        if name == "github.read_issue":
            return self.client.get_issue(repository, _required_int(arguments, "number"))
        if name == "github.create_branch":
            return self.client.create_branch(
                repository,
                _required_string(arguments, "branch"),
                str(arguments.get("fromBranch", "main")),
            )
        if name == "github.read_file":
            return self.client.read_file(
                repository,
                path=_required_string(arguments, "path"),
                ref=str(arguments.get("ref", "main")),
            )
        if name == "github.write_file":
            return self.client.write_file(
                repository,
                path=_required_string(arguments, "path"),
                branch=_required_string(arguments, "branch"),
                message=_required_string(arguments, "message"),
                content=_required_string(arguments, "content"),
                sha=arguments.get("sha"),
            )
        if name == "github.create_pull_request":
            return self.client.create_pull_request(
                repository,
                title=_required_string(arguments, "title"),
                head=_required_string(arguments, "head"),
                base=_required_string(arguments, "base"),
                body=str(arguments.get("body", "")),
                draft=bool(arguments.get("draft", True)),
            )
        if name == "github.get_pull_request":
            return self.client.get_pull_request(repository, _required_int(arguments, "number"))
        if name == "github.close_pull_request":
            return self.client.close_pull_request(repository, _required_int(arguments, "number"))
        if name == "github.delete_created_branch":
            return self.client.delete_branch(repository, _required_string(arguments, "branch"))
        raise ValueError(f"unknown GitHub tool: {name}")

    @staticmethod
    def _validate(payload: dict[str, Any], headers: Mapping[str, str]) -> None:
        if payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
            raise ValueError("a JSON-RPC 2.0 request is required")
        if headers.get("mcp-protocol-version") != MCP_VERSION:
            raise ValueError(f"MCP-Protocol-Version must be {MCP_VERSION}")
        if headers.get("mcp-method") != payload["method"]:
            raise ValueError("Mcp-Method header does not match the body")
        if payload["method"] == "tools/call":
            params = payload.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                raise ValueError("tools/call requires params.name")
            if headers.get("mcp-name") != params["name"]:
                raise ValueError("Mcp-Name header does not match params.name")

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> tuple[int, dict[str, Any]]:
        return HTTPStatus.BAD_REQUEST.value, {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        }


class GitHubMCPHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        service: GitHubMCPService,
        allowed_origins: set[str] | None = None,
        *,
        upstream_secret: str | None = None,
    ) -> None:
        self.upstream_secret = upstream_secret
        self.service = service
        self.allowed_origins = allowed_origins or set()
        super().__init__(address, GitHubMCPRequestHandler)


class GitHubMCPRequestHandler(BaseHTTPRequestHandler):
    server: GitHubMCPHTTPServer

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._send(HTTPStatus.NOT_FOUND.value, {"error": "route_not_found"})
            return
        if self.server.upstream_secret and not hmac.compare_digest(
            self.headers.get("X-ProofLayer-Upstream-Secret", ""), self.server.upstream_secret
        ):
            self._send(HTTPStatus.FORBIDDEN.value, {"error": "proxy_auth_required"})
            return
        origin = self.headers.get("Origin")
        if origin and origin not in self.server.allowed_origins:
            self._send(HTTPStatus.FORBIDDEN.value, {"error": "origin_not_allowed"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_000_000:
                raise ValueError("invalid request size")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("JSON-RPC payload must be an object")
            status, result = self.server.service.process(payload, dict(self.headers.items()))
            self._send(status, result)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(
                HTTPStatus.BAD_REQUEST.value,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
            )

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("MCP-Protocol-Version", MCP_VERSION)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve_github_mcp(
    service: GitHubMCPService,
    host: str = "127.0.0.1",
    port: int = 8082,
    allowed_origins: set[str] | None = None,
) -> None:
    server = GitHubMCPHTTPServer((host, port), service, allowed_origins)
    try:
        print(f"ProofLayer GitHub MCP server listening on http://{host}:{port}/mcp")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _required_string(arguments: dict[str, Any], name: str) -> str:
    value = arguments.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _required_int(arguments: dict[str, Any], name: str) -> int:
    value = arguments.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value
