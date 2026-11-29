# ProofLayer Phase 94 — Backup Retention, Recovery Audit & Disaster-Recovery Readiness Gates

Phase 94 is **OFFLINE ONLY**: no Docker calls, container stops, snapshot writes, retention deletions, backup pruning, database writes, or promotion. It audits the already verified Phase 92 and Phase 93 backup/restoration workspaces. It does **not** prove off-host resilience, RTO/RPO, physical-host separation, external fencing, or production disaster-recovery readiness.

## Windows PowerShell — run inside the extracted `ProofLayer_Phase94` directory

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase94_audit.py" -v
python scripts/run-phase94-audit.py validate
python scripts/run-phase94-audit.py rehearse --ack-disposable
```

Use the existing **actual** source workspaces from Phases 92 and 93:

```powershell
$Phase92 = "%USERPROFILE%\Desktop\New folder119\ProofLayer_Phase92_Candidate_2026-11-15\ProofLayer_Phase92\phase92-disposable-restore-workspace"
$Phase93 = "%USERPROFILE%\Desktop\ProofLayer_Phase93_PortableRestore_01"
$Audit = Join-Path (Get-Location) "phase94-recovery-audit.json"

python scripts/run-phase94-audit.py audit `
  --phase92-workspace $Phase92 `
  --phase93-workspace $Phase93 `
  --output $Audit `
  --ack-sensitive-snapshots

python scripts/run-phase94-audit.py verify-offline `
  --report $Audit `
  --phase92-workspace $Phase92 `
  --phase93-workspace $Phase93

Get-Content $Audit -Raw
```

The `--output` path **must be new** and outside both source workspaces. Never overwrite the prior Phase 92/93 evidence. `verify-offline` without source workspace arguments only checks the local report's self-hash; providing both workspaces (as above) re-computes source snapshot and evidence hashes. A local SHA-256 self-seal is **not independent external attestation**.

## What this audit checks
- Source and portable snapshot bytes match their recorded SHA-256 and sizes.
- Prior Phase 92 and Phase 93 verified restoration reports are mutually consistent and point to different restored cluster IDs.
- Retained Phase 90 sample-key value digest matches in both restoration reports.
- The original Phase 92 workspace and Phase 93 workspace are enumerated explicitly, with no global disk scanning or outside-network operations.
- Proposed retention settings: 7 daily, 4 weekly, 12 monthly, **proposal only**. There is no scheduler, no deletion, no claim that these copies already exist, and no proof of off-host storage.
- Disaster recovery readiness gates are reported as **PASS only for evidence available** and **NOT_PROVEN** otherwise. Production remains **BLOCKED**.

## Safety
`phase92-disposable-restore-workspace/snapshot.db` and `ProofLayer_Phase93_PortableRestore_01/snapshot.db` may contain sensitive data. Do not upload or publish these files. The Phase 94 report stores workspaces' absolute paths, snapshot sizes, and hashes; share it only with appropriate recipients.

## Test scope
Unit and fixture tests do **not** perform a live off-host restore. Phase 94 is explicitly a local audit based on the actual Phase 92/93 recovery evidence.

## Phase 94 Fix 1 — Windows compatibility and output-path hardening
- The audit report output is now canonicalized with `Path.resolve(strict=False)` before comparison against both source workspace roots; this closes the path-alias/8.3-name bypass seen on Windows.
- The unit test that creates a symlink skips **only when** Windows returns `WinError 1314` (symlink privilege absent). It remains active on systems where symlink creation is authorized. Skipping this test is not evidence that actual symlink rejection was exercised on that Windows machine.
- These changes do not touch original source workspaces, Docker, or snapshots.
- **If the original Phase 94 audit report already passed `verify-offline`, keep it unchanged.** There is no need to regenerate the report or repeat prior recoveries. A new report under a distinct name is optional.
- Run `python -m unittest discover -s tests -p "test_phase94_audit.py" -v`, then `python scripts/run-phase94-audit.py verify-offline --report $Audit --phase92-workspace $Phase92 --phase93-workspace $Phase93` with the previously defined variables in Windows PowerShell.
