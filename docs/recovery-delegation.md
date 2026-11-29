# Recovery and delegation in ProofLayer v0.4

ProofLayer v0.4 adds bounded subcontracts and governed recovery without giving
an agent authority wider than its parent contract.

## Delegation invariants

A subcontract is accepted only when all of these checks pass:

- every child allowlist pattern is equal to or narrower than a parent pattern;
- the parent denylist and simulation-only rules are inherited;
- parent approval checkpoints are inherited;
- the child deadline does not exceed the parent deadline;
- the child delegation depth fits inside the remaining parent depth;
- the child's maximum cost and tool-call budgets fit inside the parent's
  remaining conserved budget.

An open child reserves its full declared budget. When it closes, ProofLayer
replaces the reservation with its actual usage. Parent actions therefore cannot
consume resources already delegated to a child.

Create a child through:

```http
POST /v1/contracts/{parentContractId}/delegate
X-ProofLayer-Admin-Token: ...
Content-Type: application/json

{
  "delegatedBy": "repository-owner",
  "contract": { "...": "child execution contract" }
}
```

See `examples/delegation-parent-contract.json` and
`examples/delegation-child-contract.json`.

## Revocation

`POST /v1/contracts/{id}/revoke` records an append-only revocation event,
invalidates outstanding short-lived authorizations, clears pending approvals,
and cascades to open descendants by default. Retrying an earlier idempotency key
cannot revive an authorization after revocation.

Use `GET /v1/contracts/{id}/authorizations/{authorizationId}/validate` to check
a short-lived authorization immediately before a delayed side effect.

## Governed recovery

Recovery actions can be typed as `inverse`, `compensating`, or `manual`. A
failed or revoked contract moves through this sequence for every action:

1. start recovery;
2. record a human approval for the declared role;
3. issue a one-time authorization for exactly the declared recovery tool;
4. record hashed completion evidence.

ProofLayer does not execute a destructive recovery tool merely because recovery
started. Every step is separately approved and recorded. When all steps pass,
the contract becomes `compensated` and receives a signed compensation receipt.

## v0.3.1 database compatibility

The SQLite schema migrates from version 1 to version 2 in place. Existing
contract snapshots, events, evidence, and receipts remain unchanged. The
Windows upgrade helper creates a safety backup before the first v0.4 start.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```
