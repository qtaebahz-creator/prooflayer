# Phase 108 — Authenticated Encrypted Backup -> Disposable etcd Recovery

## Scope

Phase 108 takes the **Phase 107 AES-256-GCM encrypted package**, authenticates
it against a previously retained manifest SHA-256 and passphrase, decrypts
files to a *new* operator-approved recovery directory, and starts a **new,
internal-only single-member etcd Docker restore** using Phase 92's verified
restore implementation. It verifies the recovered test key and records elapsed
timings. This is an encrypted-backup *recovery drill*, not proof of a second
physical host, production RTO/RPO or production readiness.

**Important security notice:** The new workspace includes plaintext
`authenticated-plaintext/snapshot.db` and a second plaintext `snapshot.db` at
workspace root; plus temporary TLS private keys produced by the disposable
restore. Use a **BitLocker-encrypted NTFS volume or another verified encrypted
volume** with restrictive access. Never use an unencrypted USB destination.
No auto-cleanup is performed; workspace remains after success or failure.
Do not share the workspace or passphrase. Do not point this at a live/production
workspace. Do not modify the source Phase 107 package or the original USB.

The encrypted package's original Phase 96 media manifest may refer to `G:` and
is **never rewritten** to claim it belongs to the new host. Its signed
content and SHA-256 are checked instead.

## Windows PowerShell — step 1: tests / preflight

Run from the extracted `ProofLayer_Phase108` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase108_encrypted_recovery.py" -v
python scripts/run-phase108-encrypted-recovery.py validate
python scripts/run-phase108-encrypted-recovery.py rehearse
```

## Step 2: set paths / pinned digest

```powershell
$Encrypted = Join-Path $HOME "Desktop\ProofLayer_Phase107_Encrypted_01"
$ManifestPin = "434f5a61bd73fc88b77537639a6c2f39e7e57f8d23d3cb3ebc098c0f234a8835"
# CHOOSE A NEW PATH ON AN ENCRYPTED, ACCESS-CONTROLLED VOLUME.
# Replace C: below with your verified encrypted drive if appropriate.
$Workspace108 = Join-Path $HOME "Desktop\ProofLayer_Phase108_Recovery_01"
Test-Path $Encrypted
Test-Path $Workspace108
```

For the first two checks expect `True` / `False` respectively. Before using
`$ManifestPin` outside the current host, compare it to an independent trusted
record; computing it only from received package is insufficient.

## Step 3: encrypted preflight (NO plaintext / NO Docker)

```powershell
python scripts/run-phase108-encrypted-recovery.py inspect `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin
```

The CLI prompts for the encryption passphrase without echoing it.

## Step 4: actual disposable recovery (creates Docker resources)

Only run after confirming the workspace parent is on verified encrypted
storage, Docker Desktop uses Linux containers, there are no sensitive live
resources targeted, and the workspace does not already exist:

```powershell
python scripts/run-phase108-encrypted-recovery.py exercise `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --recovery-workspace $Workspace108 `
  --observer-label "same Windows lab local test (not independent)" `
  --ack-sensitive-snapshot `
  --ack-disposable `
  --ack-isolated-restore `
  --ack-plaintext-workspace-encrypted
```

This command requests the passphrase, writes plaintext and temporary TLS
materials to the new workspace, starts a disposable etcd container in an
**internal Docker network without exposed host ports**, verifies a test value,
and emits two timings. `restore_to_verified_key_seconds` excludes decryption;
`decrypt_restore_verify_scoped_seconds` includes authenticated decryption and
restore verification but **excludes** outage detection, planning, device
provisioning and application service recovery. Neither is production RTO.
RPO cannot be measured from a snapshot without a last-commit timeline.

Do NOT rerun on the same workspace. A failure may leave sensitive plaintext
or Docker resources for examination. No automatic cleanup is permitted.

## Step 5: offline evidence check (no Docker / no passphrase)

```powershell
python scripts/run-phase108-encrypted-recovery.py verify-report `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --recovery-workspace $Workspace108

$Report108 = Join-Path $Workspace108 "phase108-encrypted-recovery-evidence.json"
Get-Content $Report108 -Raw
```

The offline check validates manifest/ciphertext SHA-256, plaintext SHA-256,
Phase 96 original metadata, the Phase 107 decryption receipt, Phase 92 restore
and KV verification evidence, and the report seal. It does NOT re-run live
etcd verification or independently attest the host. To rerun a full test, use
a **new** workspace and a distinct challenge; never overwrite an old one.

## On a distinct physical host

Transfer only the encrypted package and program; do not transfer prior private
witness keys. Out-of-band pin the encrypted manifest SHA-256. Ensure full-disk
encryption and limited operator access before decryption. Execute the same
steps on that host and collect independent third-party identity and
fault-domain evidence separately. The tool intentionally still outputs
`INDEPENDENT_HOST: NOT_PROVEN` because a self-declared label does not prove
hardware provenance.

## Remaining readiness gates

Independent host, independent fault domain, recovery under physical source host
loss, independently attested encryption key custody, production RTO/RPO,
external fencing/HA and application-level recovery remain **NOT_PROVEN**;
`DR_READY: NO`, `PRODUCTION: BLOCKED`.
