# ProofLayer Phase 92 — Isolated Snapshot and Restore Integrity

**Status: Candidate. No Docker or etcd runtime was executed by the package author.**

Phase 92 tests a **real etcd v3.6 snapshot** from the existing three-container
Phase 87 disposable lab and **restores it in a separate, internal-only, new
single-member etcd cluster**. It then checks the Phase 90 retained test key
and its SHA-256 digest from the restored cluster. It never stops, recreates,
deletes, writes to, or changes membership of the source cluster.

**Important scope**: One Docker Desktop host only. This is not independent host
HA, not recovery from destroyed physical storage, not an offsite backup, not
an RPO/RTO measurement, and **not** production disaster recovery. The Snapshot
is **UNENCRYPTED and may include all keys and sensitive data** stored in the
source cluster. **Do not share or sync the Phase 92 workspace**. Use only your
dedicated disposable lab without production data. No public ports are opened.

## A. Run offline tests on Windows, inside ProofLayer_Phase92

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase92_restore.py" -v
python scripts/run-phase92-restore.py validate
python scripts/run-phase92-restore.py rehearse --ack-disposable
Get-Content "phase92/local-reports/phase92-decision.json" -Raw
```

## B. Operator-controlled REAL snapshot (no destructive source action)

The original Phase87 lab is preserved; it must already be healthy. The Phase90
success report and BOTH Phase91 evidence files are prerequisites. The workspace
MUST NOT exist before starting.

```powershell
$ExistingLab = "%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab"
$Phase90Report = "%USERPROFILE%\Desktop\New folder117\ProofLayer_Phase90_Candidate_2026-11-14\ProofLayer_Phase90\phase90-live-report.json"
$Phase91Dir = "%USERPROFILE%\Desktop\New folder118\ProofLayer_Phase91_Candidate_2026-11-15\ProofLayer_Phase91"
$Baseline = Join-Path $Phase91Dir "phase91-baseline-evidence.json"
$Followup = Join-Path $Phase91Dir "phase91-followup-evidence.json"
$Workspace = Join-Path (Get-Location) "phase92-disposable-restore-workspace"

python scripts/run-phase92-restore.py snapshot `
  --lab-dir $ExistingLab `
  --phase90-report $Phase90Report `
  --phase91-baseline $Baseline `
  --phase91-followup $Followup `
  --workspace $Workspace `
  --ack-disposable `
  --ack-readonly-live `
  --ack-sensitive-snapshot
```

Expected: `PHASE92_RESTORE: LIVE_SNAPSHOT_CAPTURED_AND_CHECKED`

This creates `snapshot.db` and `snapshot-evidence.json` under the workspace.
The snapshot is captured by a short-lived etcdctl container on the existing
internal Phase87 network, with only a copied client certificate/private key.
The Phase87 CA private key is **not** mounted in that container. An offline
`etcdutl snapshot status` verifies the captured file format.

## C. Isolated restore (launches ONE disposable NEW container)

```powershell
python scripts/run-phase92-restore.py restore `
  --workspace $Workspace `
  --ack-disposable `
  --ack-isolated-restore
```

Expected: `PHASE92_RESTORE: ISOLATED_RESTORED_CONTAINER_STARTED_NOT_YET_VERIFIED`

The restore is performed using `etcdutl snapshot restore` in an offline
`--network none` container. A **new** single-node restore container is then
created on its own `--internal` Docker network, with freshly generated TLS
certificates and **no published host ports**. It does not join or replace the
three original etcd members.

If this step fails midway, DO NOT delete workspace or its snapshot. It is
sensitive and the restore may be partially prepared. Inspect the error and
recover the separate restore environment deliberately. Do not re-run restore
with the same workspace until diagnosing the state.

## D. Independent verification of restored data

```powershell
python scripts/run-phase92-restore.py verify-live `
  --workspace $Workspace `
  --ack-disposable `
  --ack-readonly-live

Get-Content (Join-Path $Workspace "verification-evidence.json") -Raw
```

Expected: `PHASE92_RESTORE: ISOLATED_RESTORED_TEST_KEY_VERIFIED_LIVE`.

The restored cluster ID is expected to differ from the original; the restored
KV value SHA-256 must equal the preexisting Phase90 digest. The value itself
is not printed in the verification report.

## E. Verify the source still runs (read-only)

```powershell
$Compose = Join-Path $ExistingLab "compose.phase87.json"
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
docker compose -p prooflayer-phase87-disposable -f $Compose exec -T etcd-a `
  /usr/local/bin/etcdctl `
  --endpoints=https://etcd-a:2379,https://etcd-b:2379,https://etcd-c:2379 `
  --cacert=/tls/ca.crt --cert=/tls/observer.crt --key=/tls/observer.key `
  endpoint health -w table
```

No automatic cleanup is provided; this prevents deleting data or containers
without deliberate human review. Keep the workspace protected and exclude it
from uploads, version control and shared drives.

## Scope of acceptance

* Offline tests PASS: package preparation only.
* Live snapshot PASS: one real snapshot from healthy source, not restore proof.
* Isolated restore PASS: offline restored files + isolated container started;
  key integrity is still pending.
* Live verification PASS: restored test key matches Phase90 digest, but not
  independent host or physical-storage-loss recovery.
* HA, RTO, RPO: NOT_PROVEN; production: BLOCKED.
