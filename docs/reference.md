# ProofLayer Starter — technical reference

> **Full technical reference.** This page was the project's original README. The shorter overview
> is in the main [README](../README.md).


ProofLayer is an open, model-neutral execution-contract layer for AI agents.
It sits between an agent and its tools, checks every proposed action against a
machine-readable contract, records evidence, and closes work only when the
declared success criteria are verified.

This repository is a Python reference implementation for the compatible `0.1.0`
and `0.2.0` contract formats, the stable `0.5.0` public-verification release,
and the stable `0.6.0` independent-trust release. The runtime uses
`cryptography` for Ed25519 receipt and manifest signatures.

## What is included

- JSON Schemas for execution contracts and fulfillment receipts.
- A framework-neutral authorization gateway.
- Contract lifecycle enforcement.
- Tool, budget, deadline, approval, and idempotency controls.
- Conserved parent/subcontract budgets and delegation-depth enforcement.
- Inherited denials, simulation rules, and approval checkpoints for children.
- Cascading authority revocation and short-lived authorization validation.
- Typed, separately approved recovery actions and compensation receipts.
- Evidence-based fulfillment.
- A tamper-evident hash-chain event ledger.
- Durable SQLite contract snapshots, event history, and restart recovery.
- Validated live backups, startup-safe staged restoration, and automatic
  storage integrity checks.
- Ed25519 receipt and manifest signing with a distributable public keyring.
- Dual-signed receipt-key rotation with retained verification of older keys.
- Secret-free trust anchors that pin an exact public-keyring state.
- Signed, fail-closed revocation of retired receipt keys.
- Legacy v0.4 HMAC verification during migration.
- A minimal HTTP reference API using only the Python standard library.
- A stateless MCP `2026-07-28` policy proxy and provisional ProofLayer MCP
  extension profile.
- A GitHub MCP connector with GitHub App installation-token authentication.
- A local Control Center for lifecycle actions, approvals, GitHub/CI evidence,
  event inspection, backup/recovery, signed receipts, and portable evidence
  bundle and trust-anchor download.
- A preview-first contract wizard for guided root-contract creation, portable
  JSON import, and bounded child delegation without manual REST commands.
- A read-only recovery dry run that exposes steps, roles, gates, and budgets
  before recovery can enter its approval workflow.
- Criterion-aware browser evidence: human criteria require explicit operator
  confirmation, while GitHub/CI forms appear only for compatible criteria.
- A portable offline verifier for signed bundle manifests, file hashes, global
  ledger proofs, receipts, revocation state, and durable evidence consistency.
  v0.6 bundles can be pinned to a secret-free trust anchor obtained through a
  separate trusted channel.
- A GitHub coding-agent example and conformance-style end-to-end tests.

## Non-goals for this release

- It is not an agent builder or model router.
- It does not store OAuth credentials.
- It does not make semantic LLM judgments authoritative.
- It does not claim production-grade identity, hardware-backed key management,
  or compliance.
- Its approval page uses a local shared admin token, not production identity.
- Its HTTP MCP transport supports JSON responses, not streaming SSE.
- It does not require blockchain, a central ProofLayer service, or a specific
  model provider.

## Core quick start

Python 3.11 or newer is required.

```bash
cd prooflayer-starter
PYTHONPATH=src python -m prooflayer validate examples/coding-contract.json
PYTHONPATH=src python -m prooflayer demo examples/coding-contract.json
PYTHONPATH=src python -m unittest discover -s tests -v
```

Run the reference API:

```bash
PROOFLAYER_HMAC_SECRET=local-development-secret \
  PYTHONPATH=src python -m prooflayer serve --port 8080
```

Health check:

```bash
curl http://127.0.0.1:8080/health
```

## GitHub pilot

Start with a disposable test repository, never a production repository. Create
a GitHub App, install it only on that test repository, then follow the exact
Windows instructions in [`docs/windows-pilot.md`](windows-pilot.md) or the
platform-neutral notes in [`docs/github-pilot.md`](github-pilot.md).

After configuring the five required environment variables:

```bash
python -m pip install -e ".[github-app]"
prooflayer validate examples/github-pilot-contract.json
prooflayer pilot-github --contract examples/github-pilot-contract.json
```

On Windows, the simplest path is a one-time guided setup followed by a single
start command:

```powershell
.\scripts\setup-control-center.ps1
.\scripts\start-control-center.ps1
```

The second command restores durable state, generates a fresh dashboard login
token, starts all three local services, opens `http://127.0.0.1:8080/ui`, and
prints the temporary login token.
See [`docs/control-center.md`](control-center.md).

The Windows launcher first checks ports `8080`–`8082`. It avoids duplicate startup
when ProofLayer already runs, blocks on unrelated port owners without killing
them, and records non-secret resume metadata. Diagnose or apply only bounded
environment repairs with `scripts\repair-control-center.ps1`; see
[`docs/windows-launcher.md`](windows-launcher.md).

To upgrade an existing v0.3.1–v0.4.1 Windows installation without re-entering the
GitHub App values or moving the key again:

```powershell
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```

The helper creates a timestamped pre-upgrade SQLite backup, preserves
`%USERPROFILE%\.prooflayer`, preserves or initializes the Ed25519 receipt
identity, and
lets startup apply any required schema migration safely. See
[`docs/recovery-delegation.md`](recovery-delegation.md).

In v0.4.1, open the dashboard and select **Create or import contract**. The
wizard validates the full document, rejects credential-like fields, shows the
effective inherited tools, denials, budget, deadline, and authority source,
then saves only a draft after explicit confirmation. See
[`docs/contract-wizard.md`](contract-wizard.md).

For a failed or revoked contract with declared recovery actions, select
**Preview recovery plan**. The dry run performs no mutation and issues no
authorization; it displays every step and gate before a separately confirmed
start. See [`docs/recovery-dry-run.md`](recovery-dry-run.md).

To verify a downloaded evidence bundle without starting ProofLayer or using the
network, run on Windows:

```powershell
.\scripts\verify-evidence-bundle.ps1 "C:\path\to\evidence-bundle.zip"
```

The verifier pins the public keyring from the local configuration. For stronger
independent assurance, export a trust anchor through a separate channel and
pass it with `-TrustAnchorPath`. The verifier writes a machine-readable
PASS/FAIL report and fails closed when a file, hash, ledger anchor, receipt, key
transition, revocation, trust anchor, or signature is invalid. See
[`docs/offline-verifier.md`](offline-verifier.md).

The dashboard's **Public verification** card shows the active Ed25519 key and
fingerprint and downloads the secret-free public keyring. To rotate the receipt
key while ProofLayer is stopped:

```powershell
.\scripts\rotate-receipt-key.ps1 -ConfirmRotation
```

The transition is signed by both the retiring and replacement keys. See
[`docs/public-signing.md`](public-signing.md).

In v0.6, export the current secret-free trust anchor after setup and after
every key rotation or revocation:

```powershell
.\scripts\export-trust-anchor.ps1
```

Distribute that file separately from evidence bundles. A retired key can be
hard-revoked only after a later active key exists; see
[`docs/trust-anchors-and-revocation.md`](trust-anchors-and-revocation.md).

The dashboard can create a consistent backup while ProofLayer is running. A
restore request is validated and staged, then applied on the next start with a
pre-restore safety copy. Backups are written under
`%USERPROFILE%\.prooflayer\backups`.

The pilot starts three loopback-only services:

- `8080`: contract API, evidence endpoint, and ProofLayer Control Center.
- `8081`: ProofLayer MCP endpoint for the agent.
- `8082`: internal GitHub MCP upstream.

On first use the contract is loaded as a draft. It must be explicitly approved
and activated before any tool call can reach GitHub. Later runs restore its last
state, evidence, event chain, and receipt from SQLite.

## Reference API flow

1. `POST /v1/contracts` — register a contract.
2. `POST /v1/contracts/{id}/approve` — approve the contract.
3. `POST /v1/contracts/{id}/activate` — activate enforcement.
4. `POST /v1/contracts/{id}/actions/authorize` — request a decision before a tool call.
5. `POST /v1/contracts/{id}/approvals` — record a human approval checkpoint.
6. `POST /v1/contracts/{id}/evidence` — submit independently obtained evidence.
7. `POST /v1/contracts/{id}/fulfill` — close only when all required criteria pass.
8. `GET /v1/contracts/{id}` — inspect the current state.
9. `POST /v1/contracts/{id}/delegate` — create a bounded subcontract.
10. `POST /v1/contracts/{id}/revoke` — revoke authority and open descendants.
11. `POST /v1/contracts/{id}/recovery/*` — approve and verify governed recovery.
12. `GET /v1/contracts/{id}/recovery/dry-run` — preview recovery without mutation.

The gateway returns one of:

- `allow`
- `deny`
- `require_approval`
- `simulate_only`

## Neutrality rules

The core specification and conformance tests must remain usable without the
hosted product. Provider integrations belong in adapters, not in the contract
semantics. No model, cloud, agent framework, identity provider, or payment
network receives privileged status in the core.

## Repository map

```text
spec/                 Contract and receipt schemas
src/prooflayer/       Reference runtime and HTTP API
examples/             Portable example contracts
tests/                Behavior and conformance tests
docs/                 Architecture and protocol notes
scripts/              Local pilot launch helpers
```

## Security warning

New receipts use a local Ed25519 private key protected by Windows folder
ACLs. The older HMAC secret remains DPAPI-protected only so v0.4 receipts can
still be verified. Production deployments should use managed or hardware-backed
signing and authenticated human/workload identities. v0.6 adds signed
revocation state and exact keyring pinning, but operators must distribute trust
anchors themselves through an independent channel. It still does not provide
database encryption, multi-user isolation, certificate-based identity, or a
transparency service. See
[`docs/durability.md`](durability.md).

## License

Reference code is licensed under Apache-2.0. Specification documents are
intended to remain open and may later be separated under CC BY 4.0 as the
standards process matures.

## Phase31 staging-readiness rehearsal

See `milestones/phase31/README.txt`. This remains strictly disposable, not production deployment.
