# Reference architecture

## Core boundary

The agent proposes an action. ProofLayer decides whether the action is within
the active contract. Only an allowed decision may be exchanged for a short-lived
tool authorization by a production adapter.

```text
Agent -> Gateway -> Policy decision -> Tool adapter -> External system
                    |                                |
                    +------ Event ledger <-----------+
                    +------ Evidence verifier -------+
```

## Trust separation

- The acting agent proposes work but cannot declare itself successful.
- The gateway enforces permissions and resource bounds.
- Verifiers obtain evidence from authoritative systems where possible.
- A signer attests to the final receipt.
- The ledger preserves the causal sequence of decisions and evidence.

## Extension points

- `Signer`: HMAC in development; external Ed25519/JWS/KMS in production.
- Tool adapter: MCP, A2A, REST, browser automation, or internal RPC.
- Evidence verifier: deterministic API check, external attestation, authenticated
  human approval, or explicitly non-authoritative semantic evaluation.
- Ledger store: in-memory reference, durable SQLite hash chain, or an external
  transparency log.

## Durable local runtime

The v0.5 pilot stores runtime snapshots and the global event hash chain in
SQLite using WAL mode and full synchronous writes. At startup, snapshots are
validated through the same contract parser before they are admitted into the
gateway. The contract file must match the stored document hash, preventing a
modified file from silently inheriting an earlier contract's state.

The database contains no GitHub private key, Ed25519 private key, or legacy
receipt-signing secret. On Windows the Ed25519 key stays in the protected keys
directory and the older HMAC secret is stored separately using user-scoped
DPAPI. SQLite is a local durability mechanism, not a production identity,
encryption, or multi-tenant isolation boundary.

## Action recovery classes

| Class | Example | Required handling |
| --- | --- | --- |
| read-only | fetch issue | normal authorization |
| reversible | create branch | snapshot or inverse operation |
| compensatable | charge payment | refund or offset workflow |
| irreversible | send external message | preview and approval before execution |

Every declared v0.4 recovery step has its own human approval, one-time tool
authorization, and hashed completion evidence. Recovery authority is separate
from ordinary execution authority and has an explicit cost and call budget.

## Delegation conservation

ProofLayer treats an open subcontract's maximum cost and tool calls as reserved
parent capacity. A child cannot widen tools, remove inherited denials or
approval checkpoints, extend the deadline, or delegate beyond remaining depth.
Pausing or revoking an ancestor blocks the complete descendant chain.

## Next protocol work

1. Bind contracts to authenticated principal and agent identities.
2. Publish MCP and A2A extension profiles.
3. Define a W3C Verifiable Credential receipt profile.
4. Add authenticated multi-user approval identities.
