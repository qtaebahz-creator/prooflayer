# ProofLayer MCP extension profile 0.2-alpha

Provisional extension identifier:

```text
org.prooflayer/execution-contracts
```

The identifier is provisional until a permanent project domain and governance
process are established.

## Protocol baseline

This profile targets MCP `2026-07-28` over stateless Streamable HTTP. Every
request carries `MCP-Protocol-Version` and `Mcp-Method`; `tools/call` also
carries `Mcp-Name`. A gateway MUST reject a request when the headers and JSON-RPC
body disagree.

## Contract binding

A tool call binds to one execution contract through both:

```http
ProofLayer-Contract-Id: aec.github.fix-73
```

and, when the client can supply extension metadata:

```json
{
  "_meta": {
    "org.prooflayer/contractId": "aec.github.fix-73",
    "org.prooflayer/idempotencyKey": "attempt-101",
    "org.prooflayer/estimatedCostUsd": 0.02
  }
}
```

If the two contract identifiers are both present and differ, the gateway MUST
deny the request. A deployment MAY require the HTTP header so infrastructure can
route and authorize without trusting model-generated metadata.

## Decisions

- `allow`: forward immediately with a short-lived authorization identifier in
  `_meta.org.prooflayer/authorizationId`.
- `deny`: return JSON-RPC error `-32043` with the policy reason.
- `require_approval`: return an MCP `input_required` result. The acting agent's
  `inputResponses` MUST NOT by itself constitute human approval; an authenticated
  approval service records the approval, then the client retries.
- `simulate_only`: return the policy decision without forwarding a side effect.

## Security requirements

- Validate `Origin` on local HTTP servers.
- Bind local development servers to loopback by default.
- Configure a fixed upstream URL; never accept an arbitrary upstream per request.
- Strip client authorization credentials unless explicitly configured for the
  fixed upstream.
- Do not place OAuth tokens or private evidence in contract metadata.
- Verify contract identifiers from infrastructure-controlled headers in
  production.

