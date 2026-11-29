# ProofLayer v0.6.0 — Windows

Use this release from a new extracted folder. Do not copy it over an older
ProofLayer source folder, and never delete `%USERPROFILE%\.prooflayer`; that
protected folder contains the durable database, configuration, backups,
signing keys, public keyring, and the path to the GitHub App key.

## Upgrade from v0.3 through v0.5.0

Close the old ProofLayer PowerShell window with `Ctrl+C`, extract this ZIP into
a new folder, open PowerShell inside that folder, then run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\upgrade-control-center.ps1
.\scripts\start-control-center.ps1
```

The upgrade script keeps the existing configuration, database, backups, GitHub
key, Ed25519 identity, public keyring, and legacy DPAPI material. It creates a
pre-v0.6 SQLite backup. The start script applies any migration, opens the Control
Center, and prints a fresh temporary login token. Do not run setup, stage a restore, or delete
`%USERPROFILE%\.prooflayer` during this upgrade.

## First installation

For a new computer or user profile, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\setup-control-center.ps1
.\scripts\start-control-center.ps1
```

When setup asks for the GitHub private-key path, provide the path to the `.pem`
file. Do not paste the key contents into PowerShell, a contract, or a chat.

## Independent trust in v0.6 Stable

New receipts and evidence-bundle manifests are signed with Ed25519. The
dashboard contains a **Public verification** card with the active key ID,
SHA-256 fingerprint, and a public-keyring download. The public file contains no
private key and no shared verification secret.

Verify a downloaded bundle without starting ProofLayer or using the network:

```powershell
.\scripts\verify-evidence-bundle.ps1 "C:\Users\USER\Downloads\<contract>-evidence-bundle.zip"
```

First export a secret-free trust anchor and copy it through a channel separate
from the evidence bundle:

```powershell
.\scripts\export-trust-anchor.ps1
```

Then verify with the independently obtained anchor:

```powershell
.\scripts\verify-evidence-bundle.ps1 ".\bundle.zip" -TrustAnchorPath ".\prooflayer-trust-anchor.json"
```

The default verifier still pins the public keyring in the protected local
configuration. A separately received keyring can also be selected explicitly:

```powershell
.\scripts\verify-evidence-bundle.ps1 ".\bundle.zip" -PublicKeyringPath ".\trusted-public-keyring.json"
```

`embedded-self-asserted` verifies integrity but not an independently established
identity. `pinned-public-keyring` pins one supplied keyring;
`pinned-trust-anchor` additionally records an independently distributable exact
keyring digest and revocation policy. See `docs\trust-anchors-and-revocation.md`.

## Receipt-key rotation

Stop ProofLayer cleanly first. Rotation refuses to run while any required local
port is busy and requires explicit operator confirmation:

```powershell
.\scripts\rotate-receipt-key.ps1 -ConfirmRotation
```

The retired private key is archived under the protected keys directory, and the
public transition is signed by both old and new keys. Restart ProofLayer, then
export and redistribute a new trust anchor before verifying one older bundle and
one newly exported bundle.

## Hard-revoke a retired receipt key

Revocation invalidates artifacts signed by that key when verified against the
new anchor. The active key cannot be revoked; rotate it first. With ProofLayer
stopped:

```powershell
.\scripts\revoke-receipt-key.ps1 -KeyId "receipt-ed25519-..." `
  -Reason "key compromise" -ConfirmRevocation
.\scripts\export-trust-anchor.ps1 -Force
```

Redistribute the replacement anchor through the trusted channel. Preserve the
automatically archived pre-revocation keyring for investigation, not as current
trust material.

## Safe Windows launcher

The start command now performs a read-only preflight before unlocking secrets
or opening the database. It distinguishes between free ports, an existing
ProofLayer process, and an unrelated process on ports `8080`–`8082`. It never
kills another process automatically. If ProofLayer is already running, it
directs the operator back to the existing browser session without creating a
duplicate service or a misleading login token.

Each successful run records non-secret resume metadata under the protected
ProofLayer folder: version, extracted project directory, process ID, local
URLs, and clean stop status. It records no dashboard token, HMAC secret, DPAPI
content, or GitHub key. For diagnosis or narrowly bounded environment repair:

```powershell
.\scripts\repair-control-center.ps1
.\scripts\repair-control-center.ps1 -Apply
```

The repair command may recreate a missing project `.venv` or backup directory.
It refuses to recreate, delete, replace, or restore configuration, SQLite,
DPAPI signing material, or the GitHub private key. See
`docs\windows-launcher.md`.

## Legacy artifacts

Existing v0.4 HMAC receipts and `0.3` bundles remain verifiable. The Windows
verifier temporarily unlocks the current user's DPAPI-protected legacy secret
inside the process and removes it afterward. New public-signature artifacts do
not require that secret.

## Retained from v0.4.1-alpha.2

From the dashboard select **Create or import contract**. The preview-first
wizard can create a root contract, import portable JSON, or propose a bounded
child contract. Before saving it shows the effective allowlist, inherited
denials, budget, deadline, and authority source. Saving always creates a draft;
approval and activation remain separate operator actions.

Contract pages now match evidence controls to each criterion. Human criteria
show an explicit reviewer-confirmation form; GitHub/CI verification appears
only for criteria that accept those sources. Failed or revoked contracts with
declared recovery actions open a read-only **Recovery Dry Run** before recovery
can start. The preview executes nothing, changes no state, and issues no tool
authorization.

During an upgrade, an existing durable contract remains authoritative. If the
new ZIP contains a different bootstrap example with the same contract ID,
ProofLayer prints a warning and safely ignores that file instead of blocking
startup or replacing the stored contract.
