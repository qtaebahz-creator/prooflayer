# ProofLayer — Phase 51: Local Disaster Recovery Rehearsal

**Scope:** local disposable PostgreSQL recovery, not a production or independent-host disaster-recovery approval. **HA is NOT_TESTED.**

## Purpose and safety model

This stage consumes an **existing synthetic Phase50 encrypted `.p50enc` backup**, authenticated with its external AES-256-GCM key and an independent, exact SHA256 digest previously recorded in `phase50-decision.json`. The operator provides an existing **separate recovery directory** outside the project and away from the key directory. The tool copies the original encrypted archive, authenticates the copy, and restores from that copy into a **randomly named new** PostgreSQL container and new named Docker volume. The container has **no ports and no network access**. It does **not** remove the original archive, source database or source volume. It removes only the new disposable container and volume it creates, retaining the encrypted recovery copy for audit.

Other controls: refuse missing/wrong hash, wrong key, corrupt archive, unexpected archive context, short plaintext, linked archive/key, paths within project, and recovery directory equal to backup or key directory. Trivy HIGH/CRITICAL/UNKNOWN policy and patched image identity are checked before Docker restoration. After recovery, check both sample tenants and forced RLS with a non-bypass reader.

## Windows PowerShell resume, using the existing Phase50 archive

Unzip Phase51 and open PowerShell in the folder `ProofLayer_Phase51`. Use the **same external encryption key** that successfully restored Phase50. The source archive and SHA256 below are from the user's previous Phase50 drill; the source path only works if that retained file exists:

```powershell
$env:PYTHONPATH = "src"
$keyFile = Join-Path $HOME "prooflayer-phase50-demo-key\backup-key.bin"
$archive = Join-Path $HOME "prooflayer-phase50-encrypted-backups\prooflayer-phase50-disposable-a5f50716a33981.p50enc"
$archiveSha256 = "3563567654a1b9f7c1552252e3c39e60f6e31bcf3da6185a4d33a71d4a876c88"
$recoveryDir = Join-Path $HOME "prooflayer-phase51-recovery-copy"
New-Item -ItemType Directory -Force $recoveryDir | Out-Null

Test-Path $keyFile
Test-Path $archive
(Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()

python scripts/run-phase51-dr.py rehearse `
  --key-file "$keyFile" `
  --archive "$archive" `
  --expected-sha256 "$archiveSha256" `
  --recovery-dir "$recoveryDir" `
  --ack-disposable `
  --ack-recovery-copy

Get-Content "milestones/phase51\local-reports\phase51-decision.json" -Raw
```

If the Phase50 archive was moved or deleted, **do not invent a new hash**; repeat the Phase50 disposable rehearsal to create a new synthetic backup, then use `archive_path` and `archive_sha256` from its own report.

Run an optional offline check of the **retained recovery copy** (`recovery_copy_path` in the Phase51 report):

```powershell
$report = Get-Content "milestones/phase51\local-reports\phase51-decision.json" -Raw | ConvertFrom-Json
python scripts/run-phase51-dr.py verify-copy `
  --key-file "$keyFile" `
  --archive "$($report.recovery_copy_path)" `
  --expected-sha256 "$archiveSha256"
```

## Expected results

```text
PASS PHASE51_INDEPENDENT_SHA256_AND_AEAD_ARCHIVE
PASS PHASE51_INDEPENDENT_ENCRYPTED_RECOVERY_COPY
PASS PHASE51_WRONG_KEY_AND_CORRUPTION_FAIL_CLOSED
PASS PHASE51_PATCHED_POSTGRES_SECURITY_GATE
PASS PHASE51_FRESH_VOLUME_RESTORED_TENANTS_AND_FORCED_RLS
PASS PHASE51_POSTGRES_IMAGE_IDENTITY_UNCHANGED
PASS PHASE51_DISPOSABLE_DRILL_WITHOUT_SOURCE_DATABASE
PHASE51_RECOVERY: PASS
PHASE51_HA: NOT_TESTED
PRODUCTION: BLOCKED
```

## Metrics and open gaps

- `rto_seconds`: elapsed time from startup of the replacement container through verified local restore, **not** a complete failover or disaster RTO. Add `--rto-budget-seconds 120` to require a local drill budget, if your environment can support it.
- `archive_file_age_seconds`: filesystem modification-time freshness observation, **not** RPO. Add `--max-archive-age-seconds 86400` for a locally-defined age budget; this does not prove backup chronology or replicated WAL recovery.
- `rpo_seconds` is always `null`: a single synthetic backup cannot establish an actual loss-of-data interval.
- No remote host, remote object store, independent compute domain, promoted replica, streaming replication, synchronous failover, automatic failover, real production backup, scheduled offsite backups, credential rollover, or organizational incident response has been tested.
- Restores synthetic Phase50 fixture only, not the complete ProofLayer tenant database/roles/extension/catalog inventory.
- Encrypting with a single locally stored key is not KMS/HSM; backup/key storage and restore operators require additional controls.
- Keep `PRODUCTION: BLOCKED`. Do not use Phase51 drill for actual production databases.
