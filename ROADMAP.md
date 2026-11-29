# Roadmap

## 0.1 — Portable contract boundary

- Contract and receipt schemas.
- Reference gateway and conformance tests.
- GitHub coding-agent example.
- Hash-chain event ledger.

## 0.2 — MCP and GitHub pilot (implemented alpha)

- Provisional MCP extension profile and stateless proxy adapter. ✓
- GitHub App connector and installation-token authentication. ✓
- Local human approval checkpoint. ✓
- Authoritative GitHub and CI evidence collection. ✓
- Local operator Control Center and signed receipt download. ✓

## 0.3 — Local durability (implemented alpha)

- Principal, workload, and agent identity binding.
- External asymmetric signing interface.
- Durable SQLite ledger storage and restart recovery. ✓
- DPAPI-protected stable local receipt signing on Windows. ✓
- Consistent live backup, validated staged restore, and integrity checks. ✓
- Portable evidence bundle export with SHA-256 manifest. ✓
- Graceful multi-service shutdown. ✓
- HTTP streaming transport and deployment hardening.
- A2A extension profile.

## 0.4 — Recovery and delegation (implemented alpha)

- Typed action recovery classes. ✓
- Portable compensation receipts and evidence bundles. ✓
- Parent/subcontract budget conservation. ✓
- Delegation-depth, deadline, and permission monotonicity. ✓
- Dispute and cascading revocation events. ✓
- Durable schema migration and Windows upgrade path. ✓

## 0.4.1 — Operator-first workflows (stable)

- Preview-first root-contract builder and JSON import. ✓
- Bounded subcontract delegation from the Control Center. ✓
- Effective authority, inherited denials, and conserved-budget review. ✓
- Credential-field rejection before durable save. ✓
- Visual recovery dry-run and criterion-aware evidence workflow. ✓
- Portable offline receipt and evidence-bundle verifier. ✓
- Clean Windows launcher with port diagnostics and resume guidance. ✓
- Non-destructive Windows environment repair with explicit refusal for
  durable-state and credential reconstruction. ✓
- Release verification on the retained Windows pilot database and backups. ✓

## 0.5 — Public verification (stable)

- Ed25519 signatures for new receipts and bundle manifests. ✓
- Secret-free public keyring and dashboard fingerprint. ✓
- Public offline verification with optional independent keyring pinning. ✓
- Dual-signed key rotation and retained historical verification. ✓
- Legacy v0.4 HMAC verification during migration. ✓
- Safe Windows upgrade and rotation workflow. ✓
- Windows acceptance on the retained pilot database and backups. ✓
- Pinned verification of pre-rotation and post-rotation bundles. ✓
- Final Windows release gate: upgrade, human-only lifecycle, public offline
  verification, tamper rejection, clean shutdown, and restart recovery. ✓

## 0.6 — Independent interoperability

- Secret-free independent trust-anchor format and export workflow. ✓
- Signed fail-closed revocation for retired receipt keys. ✓
- Offline verification pinned to an exact keyring and revocation state. ✓
- Two non-reference gateway implementations.
- Cross-vendor agent conformance matrix.
- W3C Verifiable Credential receipt profile.
- Public RFC process and technical steering committee proposal.

## Pilot targets

1. Coding agents: GitHub, CI, and issue trackers.
2. Administrative agents: registration, forms, and document submission.
3. Procurement agents: quotations, approvals, orders, and payments.
