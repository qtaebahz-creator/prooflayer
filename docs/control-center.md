# ProofLayer Control Center

The stable `0.6.0` Control Center extends the stable v0.5.0 workflow
with independent trust-anchor and revocation visibility. It remains a local interface served
by the same reference API.

## Safety boundary

- The interface binds only to `127.0.0.1` in the GitHub pilot.
- It uses a temporary admin token and an in-memory HTTP-only browser session.
- It never displays or stores the GitHub private key.
- It does not bypass the execution contract. Every button calls the same
  gateway methods used by the JSON API.
- Contract state, approvals, evidence, receipts, and the event chain persist in
  a local SQLite database. Browser sessions and login tokens remain temporary.

## Windows: first setup

Open PowerShell in the extracted ProofLayer directory. If script execution is
blocked, allow local scripts only for this PowerShell process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Run the guided setup:

```powershell
.\scripts\setup-control-center.ps1
```

The script creates or updates `.venv`, installs the GitHub App dependency, and
asks for the GitHub App ID, installation ID, GitHub login, disposable repository,
issue number, and downloaded `.pem` path. It updates the pilot contract with the
selected test target. With confirmation, it moves the private key out of
OneDrive or another synced folder into `%USERPROFILE%\.prooflayer\keys` and
restricts that directory to the current Windows user and `SYSTEM`. It also
creates the SQLite data and backup directories plus a stable receipt-signing
secret protected with Windows user-scoped DPAPI.

The non-secret GitHub identifiers and the protected key path are written to:

```text
%USERPROFILE%\.prooflayer\config.json
```

The plaintext signing secret and dashboard admin token are never written there.
The encrypted signing material and durable database live under the same
protected `%USERPROFILE%\.prooflayer` directory.

On later upgrades, a recovered durable contract always wins over a packaged
example file with the same ID. A mismatch produces a warning and the file is
ignored; the stored contract is neither replaced nor modified.

## Start the Control Center

For every later run:

```powershell
.\scripts\start-control-center.ps1
```

The script:

1. diagnoses ports `8080`–`8082` and reads only non-secret resume metadata;
2. refuses duplicate startup or an unrelated port owner without killing it;
3. reads the protected local configuration;
4. loads the protected Ed25519 private key and temporarily unlocks the legacy
   DPAPI HMAC material for verification of older artifacts;
5. opens the SQLite database and restores prior contracts and events;
6. generates a fresh temporary dashboard token;
7. validates `examples\github-pilot-contract.json`;
8. starts the contract API, MCP policy proxy, and GitHub adapter;
9. records the version, folder, local ports, and run state without secrets;
10. opens `http://127.0.0.1:8080/ui` in the default browser; and
11. prints the temporary token to paste into the login screen.

See [`windows-launcher.md`](windows-launcher.md) for stale-run guidance and the
bounded diagnose/repair command.

## Operator workflow

From the browser, the repository owner can:

1. create a root contract, import portable JSON, or delegate a bounded child
   through a preview-first wizard;
2. review effective tools, inherited denials, conserved budget, deadline, and
   authority source before saving a draft;
3. approve the draft contract;
4. activate policy enforcement;
5. inspect pending sensitive actions and record the required human approval;
6. record explicit human evidence for human criteria, or enter a repository
   and pull-request number only for criteria that accept GitHub/CI evidence;
7. fulfill the contract after every required criterion passes;
8. download the signed JSON receipt or a complete evidence bundle ZIP;
9. run a full integrity check and create a consistent live backup;
10. stage the newest validated backup for restoration on the next start;
11. inspect parent/child authority and the conserved aggregate budget;
12. revoke a contract and its open descendants; and
13. inspect a read-only recovery dry run before recovery starts; and
14. approve, authorize, and verify each declared recovery step separately.

The recovery dry run does not append an event, change the contract status,
execute an adapter, or issue an authorization. It shows the declared strategy,
recovery budget, expected effect of each step, required approval role, and the
four gates that remain after the operator starts recovery.

The v0.6 evidence bundle includes `contract.json`, `state.json`, `events.json`,
the receipt when issued, `public-keys.json`, and an Ed25519-signed
`manifest.json` with SHA-256 hashes. It excludes the GitHub key, dashboard
token, Ed25519 private key, and legacy receipt-signing secret.

## Public verification

The dashboard displays the active receipt key ID, SHA-256 fingerprint, rotation
count, and revocation count. **Download public keyring** and **Download trust
anchor** return secret-free JSON files. The dashboard download is bootstrap
material; deliver the anchor to verifiers through a separate trusted channel
when external identity assurance matters. See
[`public-signing.md`](public-signing.md).

The agent still connects only to `http://127.0.0.1:8081/mcp`. Port `8082` is the
internal GitHub upstream and must not be configured as the agent endpoint.

## Stop

Press `Ctrl+C` once in the PowerShell service window. ProofLayer ignores
additional interrupt signals during cleanup, closes all three services, and
prints `ProofLayer stopped cleanly.` The temporary Control Center
session is erased, while contract state and events remain in SQLite. Running
`start-control-center.ps1` again restores the last state and existing signed
receipt. The dashboard can create a safe live backup; stop the service before
manually copying database files. See
[`durability.md`](durability.md).
