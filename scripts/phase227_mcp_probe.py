"""Phase 227 — MCP client probe.

Records exactly what a real MCP client (for example Claude Code) sends, so the
ProofLayer proxy can be made compatible with it based on evidence, not guesses.

It is a tiny, harmless MCP server on 127.0.0.1 only. It offers two test tools
that just echo text back, answers both the stateless 2026-07-28 style and the
older initialize/session style, and writes every request to a JSON Lines log.

Secrets are never logged: Authorization, Cookie and any header containing
"token", "secret" or "key" are replaced with "<redacted>".

Usage (from the ProofLayer_GitHub_Security_Hardening folder):

    python scripts/phase227_mcp_probe.py
    # then, in another window:
    claude mcp add --transport http prooflayer-probe http://127.0.0.1:8099/mcp --header "ProofLayer-Contract-Id: probe-contract"

Stop with Ctrl+C. The log is milestones/phase227/local-reports/mcp-probe.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = ROOT / "milestones/phase227" / "local-reports" / "mcp-probe.jsonl"
SERVER_INFO = {"name": "prooflayer-probe", "version": "0.0.1"}
STATELESS_VERSION = "2026-07-28"

# Two names on purpose: one with a dot (ProofLayer's GitHub tools use dots)
# and one without, to learn whether the client accepts dotted tool names.
TOOLS: list[dict[str, Any]] = [
    {
        "name": "probe.echo",
        "description": "Test tool (dotted name). Returns the text it is given.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "probe_echo",
        "description": "Test tool (underscore name). Returns the text it is given.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    },
]

_SENSITIVE_PARTS = ("authorization", "cookie", "token", "secret", "key")


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    clean: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if any(part in lowered for part in _SENSITIVE_PARTS):
            clean[name] = "<redacted>"
        else:
            clean[name] = value
    return clean


def respond(payload: Any) -> tuple[int, dict[str, str], dict[str, Any] | None]:
    """Return (status, extra headers, body) for one JSON-RPC message."""
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return HTTPStatus.BAD_REQUEST, {}, {"jsonrpc": "2.0", "id": None,
                                           "error": {"code": -32600, "message": "invalid request"}}
    method = payload.get("method")
    request_id = payload.get("id")
    if request_id is None:  # notification (e.g. notifications/initialized)
        return HTTPStatus.ACCEPTED, {}, None
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    def ok(result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    if method == "initialize":
        requested = params.get("protocolVersion") or STATELESS_VERSION
        return HTTPStatus.OK, {"Mcp-Session-Id": str(uuid.uuid4())}, ok({
            "protocolVersion": requested,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })
    if method == "server/discover":
        return HTTPStatus.OK, {}, ok({
            "protocolVersion": STATELESS_VERSION,
            "supportedVersions": [STATELESS_VERSION, "2025-11-25", "2025-06-18"],
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })
    if method == "ping":
        return HTTPStatus.OK, {}, ok({})
    if method == "tools/list":
        return HTTPStatus.OK, {}, ok({"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name not in {tool["name"] for tool in TOOLS}:
            return HTTPStatus.OK, {}, {"jsonrpc": "2.0", "id": request_id,
                                      "error": {"code": -32602, "message": f"unknown tool: {name}"}}
        text = str(arguments.get("text", ""))
        return HTTPStatus.OK, {}, ok({
            "content": [{"type": "text", "text": f"probe received via {name}: {text}"}],
            "isError": False,
        })
    return HTTPStatus.OK, {}, {"jsonrpc": "2.0", "id": request_id,
                              "error": {"code": -32601, "message": f"method not found: {method}"}}


class ProbeServer(ThreadingHTTPServer):
    def __init__(self, address: tuple[str, int], log_path: Path) -> None:
        self.log_path = log_path
        self.count = 0
        log_path.parent.mkdir(parents=True, exist_ok=True)
        super().__init__(address, ProbeHandler)

    def record(self, entry: dict[str, Any]) -> None:
        self.count += 1
        entry = {"n": self.count, "time": time.strftime("%Y-%m-%dT%H:%M:%S"), **entry}
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        body = entry.get("body")
        label = body.get("method") if isinstance(body, dict) else type(body).__name__
        print(f"  #{entry['n']:>3}  {entry['httpMethod']:<6} {entry['path']:<10} {label}  -> {entry['status']}",
              flush=True)


class ProbeHandler(BaseHTTPRequestHandler):
    server: ProbeServer
    protocol_version = "HTTP/1.1"

    def _log(self, status: int, body: Any, response: Any) -> None:
        self.server.record({
            "httpMethod": self.command,
            "path": self.path,
            "headers": redact_headers(dict(self.headers.items())),
            "body": body,
            "status": int(status),
            "response": response,
        })

    def _send(self, status: int, extra: dict[str, str], body: Any) -> None:
        data = b"" if body is None else json.dumps(body).encode("utf-8")
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        for name, value in extra.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if 0 < length <= 1_000_000 else b""
        try:
            body: Any = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            body = {"_unparsed": raw[:2000].decode("utf-8", "replace")}
        if self.path.split("?")[0] != "/mcp":
            status, extra, response = HTTPStatus.NOT_FOUND, {}, {"error": "route_not_found"}
        elif isinstance(body, list):  # JSON-RPC batch (older clients)
            parts = [respond(item) for item in body]
            replies = [reply for _, _, reply in parts if reply is not None]
            status = HTTPStatus.OK if replies else HTTPStatus.ACCEPTED
            extra, response = {}, (replies or None)
        else:
            status, extra, response = respond(body)
        self._log(status, body, response)
        self._send(status, extra, response)

    def do_GET(self) -> None:  # noqa: N802
        self._log(HTTPStatus.METHOD_NOT_ALLOWED, None, None)
        self._send(HTTPStatus.METHOD_NOT_ALLOWED, {"Allow": "POST"}, None)

    def do_DELETE(self) -> None:  # noqa: N802
        self._log(HTTPStatus.OK, None, None)
        self._send(HTTPStatus.OK, {}, None)

    def log_message(self, format: str, *args: Any) -> None:  # silence default logging
        return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    args = parser.parse_args(argv)
    server = ProbeServer(("127.0.0.1", args.port), args.log)
    print(f"ProofLayer MCP probe listening on http://127.0.0.1:{args.port}/mcp")
    print(f"Logging every request to {args.log}")
    print("Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\nStopped. {server.count} request(s) recorded.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
