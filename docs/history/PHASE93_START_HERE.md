# ProofLayer Phase 93 — Portable Backup & Second Isolated Restore

**Candidate, 15 Nov 2026.** Author-side tests run locally; no Docker runtime or real etcd snapshots were executed by the author. The user has already verified Phase 92 live on Windows.

## What Phase 93 actually proves

1. Verify a previously successful Phase 92 `snapshot.db`, `snapshot-evidence.json`, `restore-evidence.json`, and `verification-evidence.json`.
2. Copy the **existing** snapshot bytes to a new **nonexistent** directory at a different path, with exclusive file creation and SHA-256 validation; do not copy TLS keys. No original snapshot is modified or deleted.
3. Re-validate the copied snapshot and metadata without Docker.
4. Restore the **copied** snapshot with `etcdutl snapshot restore` in a Docker container with no network, then start a fresh etcd single-member container on its **own** internal Docker network using **new TLS**. No exposed ports. Phase 92's original restored container and all three Phase 87 original members remain untouched.
5. Check the Phase 90 retained key and SHA-256 in the **new** restored cluster and require cluster identity to differ from the source **and** from the Phase 92 prior restore.

**IMPORTANT**: Separate **path** does not mean **off-host**. If both paths live on the same Windows host, disk, or failure domain, no physical durability or off-host restore has been proven. The code always records `off_host_independence_proven=false`. Even an external USB drive does not, without separate verification, establish independent, safely retained off-host storage. Phase 93 does not simulate destroying the source disk or host. `PRODUCTION: BLOCKED`; HA/RPO/RTO not proven.

**SECURITY**: `snapshot.db` is a complete plaintext etcd database backup; it may hold secrets. Do not publish, upload or commit it. Restrict ACLs; use encrypted, access-controlled removable/off-host media when approved. The tool does not clean up test data automatically. Do not use on production.

## A — Run offline checks (safe, no Docker)

In the extracted `ProofLayer_Phase93` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase93_portability.py" -v
python scripts/run-phase93-portability.py validate
python scripts/run-phase93-portability.py rehearse --ack-disposable
Get-Content "phase93/local-reports/phase93-decision.json" -Raw
```

## B — Transfer a successfully verified Phase 92 backup

Use the existing Phase 92 workspace created by the user's previous successful test:

```powershell
$Source = "%USERPROFILE%\Desktop\New folder119\ProofLayer_Phase92_Candidate_2026-11-15\ProofLayer_Phase92\phase92-disposable-restore-workspace"

# Choose a separate, already-existing parent directory. The new destination
# itself MUST NOT exist before transfer. Adapt to your actual chosen drive.
$DestinationParent = "%USERPROFILE%\Desktop"
$Destination = Join-Path $DestinationParent "ProofLayer_Phase93_PortableRestore_01"

python scripts/run-phase93-portability.py transfer `
  --source-workspace $Source `
  --destination $Destination `
  --ack-disposable `
  --ack-sensitive-snapshot `
  --ack-new-destination
```

Expected: `PHASE93_PORTABILITY: TRANSFER_INTEGRITY_VERIFIED`.

This action copies ONLY `snapshot.db` and `snapshot-evidence.json` from the Phase 92 workspace and creates `transfer-evidence.json` in the new destination. Phase 92 evidence files remain in the source workspace; they are read but not copied. Do not run a transfer twice to the same destination.

```powershell
python scripts/run-phase93-portability.py verify-transfer `
  --destination $Destination `
  --ack-disposable
```

Expected: `PHASE93_PORTABILITY: TRANSFER_INTEGRITY_VERIFIED`.

For a storage-independent test, transfer the snapshot to a **genuinely independent approved storage device or host**, then stage that copy to the test restore host. The tool's proof remains **local transfer and restore**; it does not automatically certify the physical independence, encryption, backup retention, or custody of external media.

## C — Start the SECOND isolated restore (disrupts only the NEW disposable environment)

After independently reviewing the transfer's integrity:

```powershell
python scripts/run-phase93-portability.py restore `
  --destination $Destination `
  --ack-disposable `
  --ack-isolated-restore
```

Expected: `PHASE93_PORTABILITY: SECOND_ISOLATED_RESTORED_CONTAINER_STARTED_NOT_YET_VERIFIED`.

The new container will use the Phase92-inspired disposable name prefix `prooflayer-phase92-restore-...` but will be a **different randomly named container**, with a **new** isolated network and newly generated TLS. The existing Phase92 restored container and original Phase87 cluster are not stopped, removed or reconfigured.

**On partial failure**: stop, preserve the destination workspace, and inspect it. Do not blindly rerun `restore` in the same workspace or delete Docker networks/volumes. There is no automatic cleanup.

```powershell
python scripts/run-phase93-portability.py verify-live `
  --destination $Destination `
  --ack-disposable `
  --ack-readonly-live

Get-Content (Join-Path $Destination "phase93-verification-evidence.json") -Raw
```

Expected: `PHASE93_PORTABILITY: SECOND_ISOLATED_RESTORE_KEY_VERIFIED_LIVE`.

## D — Source cluster unchanged (read-only, optional)

```powershell
$ExistingLab = "%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab"
$Compose = Join-Path $ExistingLab "compose.phase87.json"
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
```

This proves only the containers' reported running state, not their entire data contents. A separate `endpoint health` and live key verification would provide stronger evidence.

## Decision logic

- Local tests + validation + rehearsal only: **Candidate**.
- Verified transferred SHA-256 only: **Portable snapshot copy locally verified**, not restore success.
- A successful second isolated live restore + retained-key check: **Phase 93 verified for local backup portability and independent disposable restore environment**.
- Different physical machine/storage, loss-of-host recovery, offsite retention, HA, RPO/RTO, and production DR: **NOT PROVEN** unless separately tested and evidenced.
