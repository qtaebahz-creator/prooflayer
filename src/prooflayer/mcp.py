from __future__ import annotations

import base64
import json
from copy import deepcopy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .errors import ProofLayerError
from .gateway import ProofLayerGateway
from .ledger import canonical_json


MCP_VERSION = "2026-07-28"
CONTRACT_META = "org.prooflayer/contractId"
IDEMPOTENCY_META = "org.prooflayer/idempotencyKey"
COST_META = "org.prooflayer/estimatedCostUsd"
AUTHORIZATION_META = "org.prooflayer/authorizationId"


class MCPUpstream(Protocol):
    def call(
        self,
        payload: dict[str, Any],
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, Any]]: ...


class HTTPMCPUpstream:
    """Fixed-destination JSON-over-HTTP MCP upstream transport."""

    def __init__(self, url: str, timeout_seconds: float = 30.0, *, upstream_secret: str | None = None) -> None:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("upstream MCP URL must be an absolute http(s) URL")
        if parsed.username or parsed.password:
            raise ValueError("credentials must not be embedded in the upstream URL")
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.upstream_secret = upstream_secret

    def call(
        self,
        payload: dict[str, Any],
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, Any]]:
        outbound = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": headers.get("mcp-protocol-version", MCP_VERSION),
            "Mcp-Method": headers.get("mcp-method", str(payload.get("method", ""))),
        }
        name = headers.get("mcp-name")
        if name:
            outbound["Mcp-Name"] = name
        if self.upstream_secret:
            outbound["X-ProofLayer-Upstream-Secret"] = self.upstream_secret
        request = Request(
            self.url,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers=outbound,
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
                if not raw:
                    return response.status, {}
                return response.status, json.loads(raw)
        except HTTPError as exc:
            raw = exc.read()
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {"error": {"code": -32050, "message": "upstream returned non-JSON error"}}
            return exc.code, body
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ConnectionError(f"MCP upstream failed: {exc}") from exc


class MCPProxy:
    def __init__(self, gateway: ProofLayerGateway, upstream: MCPUpstream, *, pilot_scope: bool = False) -> None:
        self.gateway = gateway
        self.upstream = upstream
        self.pilot_scope = pilot_scope

    def process(
        self,
        payload: dict[str, Any],
        headers: Mapping[str, str],
    ) -> tuple[int, dict[str, Any]]:
        normalized = {key.lower(): value for key, value in headers.items()}
        request_id = payload.get("id")
        try:
            self._validate_request(payload, normalized)
            method = payload["method"]
            if method != "tools/call":
                return self.upstream.call(deepcopy(payload), normalized)

            params = payload.get("params", {})
            action = params["name"]
            meta = params.get("_meta", {})
            header_contract = normalized.get("prooflayer-contract-id")
            meta_contract = meta.get(CONTRACT_META)
            if header_contract and meta_contract and header_contract != meta_contract:
                return self._error(request_id, -32041, "contract identifier mismatch")
            contract_id = header_contract or meta_contract
            if not contract_id:
                return self._error(request_id, -32041, "execution contract is required")

            if self.pilot_scope:
                scope_reason = self._pilot_scope_reason(str(contract_id), action, params.get("arguments", {}))
                if scope_reason:
                    return self._error(request_id, -32043, "ProofLayer denied the tool call", {"decision": "deny", "reason": scope_reason})

            decision = self.gateway.authorize_action(
                str(contract_id),
                action=action,
                arguments=params.get("arguments", {}),
                estimated_cost_usd=meta.get(COST_META, 0.0),
                idempotency_key=meta.get(IDEMPOTENCY_META),
            )
            if decision["decision"] == "deny":
                return self._error(
                    request_id,
                    -32043,
                    "ProofLayer denied the tool call",
                    decision,
                )
            if decision["decision"] == "require_approval":
                state = base64.urlsafe_b64encode(
                    canonical_json(
                        {
                            "contractId": contract_id,
                            "action": action,
                            "requiredRole": decision.get("requiredRole"),
                        }
                    )
                ).decode("ascii").rstrip("=")
                return HTTPStatus.OK.value, {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "resultType": "input_required",
                        **self._approval_input_requests(action, meta),
                        "requestState": state,
                        "_meta": {
                            "org.prooflayer/decision": decision,
                            "org.prooflayer/dashboardPath": f"/ui/contracts/{contract_id}",
                        },
                    },
                }
            if decision["decision"] == "simulate_only":
                return HTTPStatus.OK.value, {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "ProofLayer simulation completed; no side effect was forwarded.",
                            }
                        ],
                        "structuredContent": {"prooflayer": decision},
                    },
                }

            forwarded = deepcopy(payload)
            forwarded_params = forwarded.setdefault("params", {})
            forwarded_meta = forwarded_params.setdefault("_meta", {})
            forwarded_meta[CONTRACT_META] = contract_id
            forwarded_meta[AUTHORIZATION_META] = decision["authorizationId"]
            return self.upstream.call(forwarded, normalized)
        except (ProofLayerError, KeyError, TypeError, ValueError) as exc:
            return self._error(request_id, -32602, str(exc))
        except ConnectionError as exc:
            return self._error(request_id, -32050, str(exc))

    @staticmethod
    def _approval_input_requests(action: str, meta: Any) -> dict[str, Any]:
        """MCP 2026-07-28 MRTR elicitation for a pending human approval.

        Phase 227: the earlier shape was not a valid ElicitRequest. Accepting the
        form in the agent grants nothing: it only tells the client to retry, and
        ProofLayer decides again from its own approval record. The elicitation is
        sent only to clients that declare form elicitation, as the spec requires.
        """
        capabilities = {}
        if isinstance(meta, dict):
            capabilities = meta.get("io.modelcontextprotocol/clientCapabilities") or {}
        elicitation = capabilities.get("elicitation") if isinstance(capabilities, dict) else None
        if not isinstance(elicitation, dict) or (elicitation and "form" not in elicitation):
            return {}
        return {
            "inputRequests": {
                "prooflayer_approval": {
                    "method": "elicitation/create",
                    "params": {
                        "mode": "form",
                        "message": (
                            f"ProofLayer: a human must approve {action} before it can run. "
                            "Approve it in ProofLayer first, then accept here to retry. "
                            "Accepting here does not approve anything by itself."
                        ),
                        "requestedSchema": {
                            "type": "object",
                            "properties": {
                                "retry": {
                                    "type": "boolean",
                                    "title": "I approved it in ProofLayer - retry now",
                                    "default": True,
                                }
                            },
                        },
                    },
                }
            }
        }

    def _pilot_scope_reason(self, contract_id: str, action: str, args: Any) -> str | None:
        """Fail-closed single-repository README pilot policy; no GitHub request is sent on denial."""
        if not isinstance(args, dict):
            return "pilot_arguments_invalid"
        doc = self.gateway.get_contract_document(contract_id)
        goal = doc.get("goal", {}).get("input", {})
        repo = goal.get("repository")
        issue = goal.get("issueNumber")
        if not isinstance(repo, str) or not repo or args.get("repository") != repo:
            return "pilot_repository_mismatch"
        if not isinstance(issue, int) or isinstance(issue, bool) or issue < 1:
            return "pilot_issue_invalid"
        branch_prefix = f"prooflayer/issue-{issue}-"
        def scoped_branch(value: Any) -> bool:
            return (isinstance(value, str) and value.startswith(branch_prefix)
                    and len(value) > len(branch_prefix)
                    and all(c.isascii() and (c.isalnum() or c in "-_/") for c in value))
        if action == "github.read_issue":
            if args.get("number") != issue:
                return "pilot_issue_mismatch"
        elif action == "github.create_branch":
            if args.get("fromBranch", "main") != "main" or not scoped_branch(args.get("branch")):
                return "pilot_branch_not_permitted"
        elif action == "github.read_file":
            ref = args.get("ref", "main")
            if args.get("path") != "README.md" or not (ref == "main" or scoped_branch(ref)):
                return "pilot_read_scope_denied"
        elif action == "github.write_file":
            if args.get("path") != "README.md" or not scoped_branch(args.get("branch")):
                return "pilot_write_scope_denied"
        elif action == "github.create_pull_request":
            if (args.get("base") != "main" or not scoped_branch(args.get("head"))
                    or args.get("draft", True) is not True):
                return "pilot_pull_request_scope_denied"
        elif action == "github.get_pull_request":
            if not isinstance(args.get("number"), int) or args["number"] < 1:
                return "pilot_pull_request_invalid"
        else:
            return "pilot_tool_not_permitted"
        return None

    @staticmethod
    def _validate_request(payload: dict[str, Any], headers: Mapping[str, str]) -> None:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            raise ValueError("a JSON-RPC 2.0 object is required")
        method = payload.get("method")
        if not isinstance(method, str) or not method:
            raise ValueError("JSON-RPC method is required")
        version = headers.get("mcp-protocol-version")
        if version != MCP_VERSION:
            raise ValueError(f"MCP-Protocol-Version must be {MCP_VERSION}")
        header_method = headers.get("mcp-method")
        if header_method != method:
            raise ValueError("Mcp-Method header does not match the JSON-RPC method")
        if method == "tools/call":
            params = payload.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                raise ValueError("tools/call requires params.name")
            if headers.get("mcp-name") != params["name"]:
                raise ValueError("Mcp-Name header does not match params.name")

    @staticmethod
    def _error(
        request_id: Any,
        code: int,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        error: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        status = HTTPStatus.BAD_REQUEST.value if code in {-32602, -32041} else HTTPStatus.OK.value
        return status, {"jsonrpc": "2.0", "id": request_id, "error": error}


class MCPProxyHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        proxy: MCPProxy,
        allowed_origins: set[str] | None = None,
    ) -> None:
        self.proxy = proxy
        self.allowed_origins = allowed_origins or set()
        super().__init__(address, MCPProxyRequestHandler)


class MCPProxyRequestHandler(BaseHTTPRequestHandler):
    server: MCPProxyHTTPServer

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._send(HTTPStatus.NOT_FOUND.value, {"error": "route_not_found"})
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
            status, response = self.server.proxy.process(payload, dict(self.headers.items()))
            self._send(status, response)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(
                HTTPStatus.BAD_REQUEST.value,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
            )

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("MCP-Protocol-Version", MCP_VERSION)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve_mcp_proxy(
    proxy: MCPProxy,
    host: str = "127.0.0.1",
    port: int = 8081,
    allowed_origins: set[str] | None = None,
) -> None:
    server = MCPProxyHTTPServer((host, port), proxy, allowed_origins)
    try:
        print(f"ProofLayer MCP proxy listening on http://{host}:{port}/mcp")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

