# ProofLayer Phase 109 — Bounded DR Drill & RTO/RPO Evidence Assessment

**Release candidate, not production-ready.** Phase 109 is a focused lab experiment using Phase 107 encrypted backup and Phase 108 disposable restore. It maintains `DR_READY: NO`, `PRODUCTION: BLOCKED`, `INDEPENDENT_HOST: NOT_PROVEN`, and `PRODUCTION_RTO_RPO: NOT_PROVEN`. It does not claim to measure full application outage or RPO: there is no independently verified last source commit, outage detection timestamp, or application service recovery.

## Security and source preservation

- `validate`, `rehearse`, `prepare`, `inspect`, `assess`, `verify-report` do **not** invoke Docker or decrypt the snapshot. `prepare`, `assess` create **new JSON files** only; other listed commands are read-only.
- `exercise` optionally calls the existing Phase 108 isolated Docker restore. This writes unencrypted snapshot files and test TLS private keys into a **new** workspace and creates an isolated Docker container/network; no host ports. It does NOT touch existing project containers, original media or encrypted package, and never automatically deletes resources. **Do not execute** before independently confirming the destination storage is encrypted and access-controlled. A command-line acknowledgement is not independent proof of encryption.
- The older `G:` snapshot remains untouched. The encrypted package is read-only. Never share decrypted data, passwords, TLS keys or private PEM files.
- Docker must be running with Linux containers. Phase 109 tests mock Docker and are **not** operational recovery evidence. To validate actual restore, run `exercise` only with a freshly created destination and operator controls. If a step fails, do not rerun in the same destination or delete source resources.

## Windows PowerShell: build trust in the encrypted package

From the extracted `ProofLayer_Phase109` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase109_dr.py" -v
python scripts/run-phase109-dr.py validate
python scripts/run-phase109-dr.py rehearse

$Encrypted = Join-Path $HOME "Desktop\ProofLayer_Phase107_Encrypted_01"
$ManifestPin = "434f5a61bd73fc88b77537639a6c2f39e7e57f8d23d3cb3ebc098c0f234a8835"
$Plan109 = Join-Path (Get-Location) "phase109-objectives.json"
$Report109 = Join-Path (Get-Location) "phase109-assessment.json"
$Workspace109 = Join-Path $HOME "Desktop\ProofLayer_Phase109_Recovery_01"
Test-Path $Encrypted
Test-Path $Plan109
Test-Path $Report109
Test-Path $Workspace109
```

Expected True, False, False, False on first run. The numeric targets below are **illustrative lab budgets**, not production-approved service-level objectives. Choose deliberate values and retain them; a successful lab budget never marks a production RTO met.

```powershell
python scripts/run-phase109-dr.py prepare `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --drill-id "Phase109 bounded local etcd drill" `
  --scoped-budget-seconds 30 `
  --proposed-rpo-seconds 300 `
  --output $Plan109

python scripts/run-phase109-dr.py inspect `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --plan $Plan109
```

## Optional Docker test (requires verified encrypted destination)

**STOP** if you cannot confirm the recovery workspace will be created on an encrypted and restricted filesystem. The earlier BitLocker `Access denied` does *not* establish encryption. No need to change Windows or BitLocker configuration merely to run Phase109; use a genuinely separate, verified encrypted test environment instead.

`exercise` is **not read-only**. It creates a disposable isolated etcd network/container and decrypts files to workspace. Confirm that no directory exists at `$Workspace109` and no file exists at `$Report109` before invoking:

```powershell
python scripts/run-phase109-dr.py exercise `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --plan $Plan109 `
  --recovery-workspace $Workspace109 `
  --output $Report109 `
  --observer-label "local Windows Docker lab, NOT independent" `
  --ack-disposable `
  --ack-isolated-docker `
  --ack-sensitive-snapshot `
  --ack-verified-encrypted-workspace `
  --ack-no-auto-cleanup
```

The CLI privately prompts for the Phase107 passphrase, without echoing it. If the local host is not demonstrably encrypted, **do not run this command**; the phase can remain at planning-only, and production gates remain blocked.

## Assess a previous Phase108 recovery instead of starting another Docker container

If a Phase108 recovery has already completed and exists in `$Workspace108`, you may assess it without running Docker; it must be associated with the same pinned encrypted package:

```powershell
python scripts/run-phase109-dr.py assess `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --plan $Plan109 `
  --recovery-workspace $Workspace108 `
  --output $Report109
```

Only use this if `$Workspace108` actually contains completed, verified Phase108 recovery evidence. Previous `inspect` output alone is insufficient.

## Evidence re-verification (no Docker)

After either successful `exercise` or `assess`:

```powershell
python scripts/run-phase109-dr.py verify-report `
  --package $Encrypted `
  --trusted-manifest-sha256 $ManifestPin `
  --plan $Plan109 `
  --recovery-workspace $Workspace109 `
  --report $Report109
Get-Content $Report109 -Raw
```

If you used `assess` on `$Workspace108`, use that same workspace for `verify-report`.

### Result meanings

- `WITHIN_LAB_BUDGET`: the **bounded lab** decrypt/restore/test-key time was within a *proposed* threshold; it is NOT production RTO.
- `OVER_LAB_BUDGET`: the bounded lab timing exceeded that threshold; it is NOT full outage duration.
- `rpo_observed_seconds: null`: RPO was not measurable from this offline snapshot.
- `production_rto_target_met: NOT_PROVEN` and `production_rpo_target_met: NOT_PROVEN` regardless of lab outcome.
- `DR_READY: NO` and `PRODUCTION: BLOCKED` until independent host, application recovery, actual full outage chronology, last commit data and HA evidence are provided.
