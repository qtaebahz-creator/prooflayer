# Changelog

## 0.6.0

- Promoted the accepted `0.6.0-rc.1` build to the stable `0.6.0` release
  without changing runtime semantics, schemas, network boundaries, or the
  retained durable state.
- Preserved the controlled Windows acceptance evidence: nine recovered
  contracts, five fulfilled, zero active, zero waiting for approval, seven
  validated backups, and SQLite integrity confirmed.
- Preserved independent verification with the current secret-free trust anchor,
  including the expected fail-closed rejection of the revoked-key bundle.
- Retained v0.5.0 as the rollback baseline and kept key rotation and revocation
  state unchanged after the RC gate.

## 0.6.0-rc.1

- Completed the controlled Windows acceptance on retained durable state: nine
  contracts were recovered after the acceptance contract, five were fulfilled,
  zero were active, zero were waiting for approval, seven backups were
  validated, and SQLite integrity remained OK.
- Verified the acceptance evidence bundle offline with a separately exported
  secret-free trust anchor at `pinned-trust-anchor` trust; verification result
  was `PASS`.
- Confirmed clean shutdown and restart recovery on Windows, including the
  durable-snapshot-authoritative behavior when the packaged bootstrap file
  differs from the stored contract.
- Retained the pre-v0.6 SQLite safety backup and the stable v0.5.0 rollback
  baseline. This candidate changes release metadata and documentation only;
  runtime semantics, schemas, and network boundaries remain unchanged from
  v0.6.0-alpha.1.

## 0.6.0-alpha.1

- Added a secret-free `prooflayer-trust-anchor/0.1` document that pins the exact
  SHA-256 digest, active key, fingerprint, rotation count, and revocation count
  of an independently distributed public keyring.
- Added fail-closed offline verification at `pinned-trust-anchor` trust. An
  invalid or stale explicit anchor is rejected and never falls back to the
  bundle's embedded keyring.
- Added `prooflayer-public-keyring/0.2` with signed hard revocation of retired
  keys. Revoked signing keys are excluded from verification even for otherwise
  valid historical artifacts; the active key must be rotated before revocation.
- Added guarded Windows helpers to export trust anchors and revoke retired keys,
  plus a protected Control Center trust-anchor download.
- Added `prooflayer-evidence-bundle/0.6` revocation metadata while retaining
  read compatibility with v0.5 keyrings and legacy v0.4 HMAC artifacts.
- Expanded the regression suite with trust-anchor, stale-anchor, hard-revocation,
  legacy-upgrade, dashboard-download, and Windows-script coverage.

## 0.5.0

- Promoted the public-verification release candidate after the complete Windows
  release gate passed on the retained durable pilot state.
- Upgraded in place without setup, restore, or deletion; eight contracts were
  recovered after the release-gate contract, four were fulfilled, zero were
  active, zero were waiting for approval, and SQLite integrity remained OK.
- Preserved six validated backups and the protected configuration, signing
  identities, public keyring, legacy verification material, and GitHub key path.
- Completed the human-only `prooflayer.v05.rc1-gate-001` lifecycle from draft
  through a signed receipt with zero authorized calls and zero recorded cost.
- Verified the final release-gate evidence bundle offline with a separately
  downloaded public keyring at `pinned-public-keyring` trust.
- Confirmed fail-closed tamper detection: a copied bundle with a changed
  `README.txt` was rejected while the original bundle continued to pass.
- Confirmed clean shutdown and restart recovery of all eight contracts, four
  fulfilled states, six validated backups, and the integrity-checked database.
- Re-ran the complete 75-test suite from source and from a clean unpacked final
  archive; the final wheel installed without network dependency resolution,
  reported version `0.5.0`, and initialized a secret-free public keyring.
- Retains the RC runtime semantics, schemas, network boundaries, and key history;
  final promotion changes release metadata and documentation only.

## 0.5.0-rc.1

- Completed Windows acceptance on the retained durable pilot state: seven
  contracts recovered after the local acceptance contract, three fulfilled,
  zero active, zero waiting for approval, and SQLite integrity confirmed.
- Preserved five validated live backups plus the independent pre-v0.5 safety
  copy without setup, restore, or deletion of durable state.
- Verified pinned v0.5 public-signature bundles and legacy v0.4 HMAC bundles
  offline, without starting ProofLayer services or using the network.
- Confirmed fail-closed behavior with an unrelated valid public keyring:
  manifest and receipt trust checks both returned `signature_key_not_trusted`
  and did not fall back to the embedded keyring.
- Completed an explicitly approved stopped-service Ed25519 rotation, retaining
  two public keys and one dual-signed transition in the public history.
- Verified both a pre-rotation and a post-rotation evidence bundle with the
  updated pinned public keyring.
- Re-ran the complete 75-test suite from source and from a clean unpacked RC
  archive. This candidate changes release metadata and documentation only; it
  does not change runtime semantics, schemas, or network behavior from alpha.1.

## 0.5.0-alpha.1

- Replaced shared-secret signing for new receipts and evidence-bundle manifests
  with Ed25519 asymmetric signatures.
- Added a secret-free public keyring, public fingerprint display, and protected
  keyring download in the local Control Center.
- Added `prooflayer-evidence-bundle/0.5` with its verification keyring embedded;
  verification can be self-contained or pinned to a keyring obtained through an
  independent channel.
- Added fail-closed public offline verification while retaining legacy v0.4 HMAC
  verification for existing bundles and receipts.
- Added explicitly confirmed, stopped-service key rotation. Each transition is
  signed by both the retiring and replacement Ed25519 keys and preserves old-key
  verification history.
- Added safe Windows setup, upgrade, start, repair, rotation, and verifier paths
  for the new identity without deleting or replacing durable SQLite state.
- Expanded the complete regression and conformance suite from 67 to 75 tests,
  plus six subtests. Windows acceptance remains required before promotion.

## 0.4.1

- Promoted the release candidate to the first stable v0.4.1 build after the
  complete 67-test suite passed both in source and from a clean unpacked ZIP.
- Completed the Windows acceptance gate with six durable contracts recovered,
  SQLite integrity verified, and a fourth validated live backup created.
- Confirmed duplicate-start prevention without a second service or login token,
  diagnose-only safe repair without durable mutations, clean shutdown, and
  successful restart recovery on Windows.
- Retained all preview-first contract creation, bounded delegation, recovery
  dry-run, human evidence, offline bundle verification, durable storage, and
  fail-closed launcher behavior introduced during the v0.4.1 prereleases.

## 0.4.1-rc.1

- Added a fail-closed Windows startup preflight for ports `8080`–`8082` before
  secrets or durable state are opened.
- Added explicit outcomes for a clean start, an already-running ProofLayer
  instance, and an unrelated port-owning process; no process is terminated
  automatically.
- Added version metadata to the loopback health response so an existing RC
  service can be identified without exposing a login token.
- Added a protected, non-secret resume-state record containing the version,
  extracted folder, process ID, local URLs, and clean-stop status.
- Added a diagnose-only Windows repair helper with an explicit `-Apply` mode
  limited to the local `.venv` and backup directory. It refuses destructive
  repair of SQLite, configuration, DPAPI material, or the GitHub key.
- Added launcher, real health-probe, stale-resume, privacy, and safe-repair
  regression coverage; the full suite now contains 67 tests.

## 0.4.1-alpha.3

- Added a portable offline evidence-bundle verifier that starts no service and
  makes no network request.
- Added signed `prooflayer-evidence-bundle/0.3` manifests covering every bundle
  payload by exact size and SHA-256 digest.
- Added a privacy-preserving global ledger proof so contract events can be
  anchored to the exported ledger root without exposing other contracts'
  payloads.
- Added receipt-signature, receipt-ledger-anchor, issuance-event, and durable
  evidence consistency checks with a machine-readable PASS/FAIL report.
- Added safe ZIP handling that rejects traversal paths, duplicate entries,
  unexpected files, and oversized archives before extraction.
- Added a Windows verifier wrapper that reuses the user-scoped DPAPI signing
  secret without printing or persisting it in the report.
- Added tamper tests for every manifest-covered file and the signed manifest.
- Expanded the full conformance and regression suite from 49 to 58 tests.

## 0.4.1-alpha.2

- Added a read-only visual recovery dry run showing the declared strategy,
  step effects, approval roles, authorization gates, and recovery budgets.
- Recovery cannot be started from the browser until the operator reviews the
  dry run and submits an explicit confirmation; previewing changes no state,
  appends no event, executes no tool, and issues no authorization.
- Added criterion-aware evidence controls. Human criteria now receive an
  explicit reviewer confirmation form, while GitHub/CI inputs appear only for
  compatible evidence sources.
- Added hashed human-evidence recording and kept fulfillment locked until every
  required criterion is verified.
- Corrected the outstanding-authority metric so expired authorizations are no
  longer counted as active.
- Made durable snapshots authoritative during startup: a changed packaged
  bootstrap file is ignored with a warning instead of blocking an upgrade.
- Expanded the full conformance and regression suite from 44 to 49 tests.

## 0.4.1-alpha.1

- Added a preview-first browser wizard for guided root-contract creation and
  portable JSON import.
- Added browser-based child delegation from active parent contracts, using the
  exact same allowlist, deadline, depth, and conserved-budget checks as the API.
- Added an effective authority review showing inherited denials, allowed tools,
  budget, deadline, parent source, and delegation depth before durable save.
- Kept approval and activation as separate human actions; wizard output always
  starts as a draft and cannot authorize execution.
- Added rejection of credential-like fields so tokens, passwords, private keys,
  and secrets cannot enter wizard-authored snapshots or evidence bundles.
- Expanded the conformance suite from 40 to 44 tests while retaining all v0.4
  delegation, revocation, durability, evidence, recovery, and MCP tests.

## 0.4.0-alpha.1

- Added parent/subcontract relationships with conservative allowlist narrowing,
  inherited denials, simulation constraints, and approval checkpoints.
- Added conserved cost and tool-call budgets: open children reserve their full
  limits and closed children contribute actual usage.
- Added deadline and delegation-depth monotonicity checks for subcontracts.
- Added cascading authority revocation, durable revocation tombstones, and
  validation for outstanding short-lived authorizations.
- Added typed inverse, compensating, and manual recovery actions with separate
  human approval, one-time authorization, evidence recording, and signed
  compensation receipts.
- Added append-only dispute events without rewriting prior evidence or receipts.
- Added SQLite schema 1-to-2 migration while retaining v0.3.1 snapshots and the
  global event hash chain.
- Added Control Center views for authority ancestry, conserved budgets,
  revocation, disputes, and governed recovery.
- Added a Windows upgrade helper that preserves the existing configuration and
  creates a pre-upgrade SQLite safety backup.
- Expanded the suite to 40 passing tests.

## 0.3.1-alpha.1

- Added consistent live SQLite backups from the local Control Center.
- Added validated, staged restoration on the next process start, including an
  automatic pre-restore safety copy.
- Added automatic and operator-triggered integrity checks for SQLite, snapshot
  envelopes, and the complete tamper-evident event hash chain.
- Added storage health, database size, backup count, last backup time, and
  pending-restore status to the dashboard.
- Added portable evidence bundle ZIP export containing the contract, state,
  events, receipt, and a SHA-256 manifest without local secrets.
- Added graceful signal-driven shutdown so repeated `Ctrl+C` does not expose a
  Python traceback during cleanup.
- Expanded the suite to 32 passing tests.

## 0.3.0-alpha.1

- Added durable SQLite snapshots for contract lifecycle state, approvals,
  idempotency decisions, evidence, usage, and signed receipts.
- Added a SQLite-backed tamper-evident event ledger that resumes its global hash
  chain after restart.
- Added automatic startup recovery with contract-document hash matching.
- Added Windows user-scoped DPAPI protection for a stable local receipt-signing
  secret, preserving receipt verification across restarts.
- Added durable-storage status to the Control Center.
- Added restart-recovery coverage; the suite now contains 27 passing tests.

## 0.2.1-alpha.1

- Added the local ProofLayer Control Center dashboard.
- Added browser controls for contract approval, activation, pause/resume, human
  action approval, GitHub evidence collection, and fulfillment.
- Added evidence progress, tamper-evident event history, receipt status, and
  signed JSON receipt download.
- Added HTTP-only local dashboard sessions so the admin token is not kept in
  page markup after login.
- Added guided Windows setup with protected key relocation and one-command
  Control Center startup.
- Expanded the suite to 26 tests with dashboard session and lifecycle coverage.

## 0.2.0-alpha.1

- Added a stateless MCP `2026-07-28` proxy with contract-bound tool calls.
- Added allow, deny, approval-required, and simulate-only MCP behavior.
- Added a GitHub REST connector and local GitHub MCP tool server.
- Added GitHub App installation authentication with short-lived token refresh.
- Added a local human-approval page for blocked side effects.
- Added optional admin-token protection for contract lifecycle mutations.
- Added authoritative pull-request, check-run, and changed-file evidence collection.
- Added Windows pilot instructions and a configurable GitHub pilot contract.
- Expanded the suite to 25 tests, including a two-server HTTP end-to-end test.

## 0.1.0-alpha.1

- Initial execution-contract and receipt schemas.
- Model-neutral policy gateway.
- Deadline, cost, call-count, allowlist, denylist, approval, and idempotency controls.
- Independent evidence closure and development receipt signing.
- Tamper-evident reference ledger.
- Dependency-free HTTP API and GitHub coding-agent example.
