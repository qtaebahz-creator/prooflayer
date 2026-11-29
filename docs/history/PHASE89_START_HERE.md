# ProofLayer Phase 89 — Controlled Majority-Loss & Fail-Closed Verification

**Candidate. No Docker was stopped or fault-injected during development.**

## Scope and safety

This is a disruptive test ONLY for the existing **Phase87 disposable 3-container etcd cluster on ONE Docker Desktop host**. It intentionally stops TWO followers. The single remaining leader should fail to complete bounded linearizable reads while it lacks a majority. The tool then requests restart of BOTH original containers and verifies all three nodes, their original identities, and successful linearizable reads. It never alters membership, writes key/value data, performs fencing, or touches PostgreSQL.

The operator MUST ensure there are no other workloads depending on the cluster and that the lab can tolerate temporary unavailability. Make a safe backup if any experimental data matters. **Do not run on production.** Automatic recovery is best effort, especially on process kill, Docker failure, or power loss. No genuine physical host independence or HA/RTO/RPO is proven.

## Step 1 — Windows offline tests (no Docker)

From the extracted `ProofLayer_Phase89` directory:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase89_quorum.py" -v
python scripts/run-phase89-quorum.py validate
python scripts/run-phase89-quorum.py rehearse --ack-disposable
Get-Content "phase89/local-reports/phase89-decision.json" -Raw
```

## Step 2 — Use EXISTING Phase87 lab; DO NOT prepare or start a new lab

```powershell
$ExistingLab = "%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab"
$Compose = Join-Path $ExistingLab "compose.phase87.json"
python scripts/run-phase87-lab.py verify --lab-dir $ExistingLab
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
```

Observe actual leader before choosing targets. In prior result `etcd-c` was leader and `etcd-a`, `etcd-b` were followers; this can change. `run` **refuses** to stop the current leader.

```powershell
python scripts/run-phase89-quorum.py dry-run --lab-dir $ExistingLab --targets etcd-a etcd-b
```

## Step 3 — OPTIONAL DISRUPTIVE real test; explicit approval required

This will sequentially stop two follower containers and restore them. Use a fresh report filename. If the leader changed and target choice is now unsafe, the command will refuse without stopping containers.

```powershell
$Report = Join-Path (Get-Location) "phase89-live-report.json"
python scripts/run-phase89-quorum.py run `
  --lab-dir $ExistingLab `
  --targets etcd-a etcd-b `
  --report $Report `
  --recovery-wait-seconds 75 `
  --ack-disposable `
  --ack-majority-loss
```

If the command fails, check the `phase89-live-report.json`, inspect `docker compose ps -a`, and **restore both original targets** with:

```powershell
python scripts/run-phase89-quorum.py recover `
  --lab-dir $ExistingLab `
  --targets etcd-a etcd-b `
  --ack-disposable
```

`recover` merely requests start; then verify all 3 endpoints healthy using your existing `etcdctl endpoint health` command. Do not run `down -v`, `rm`, `prune`, or force-recreate. Preserve the private TLS keys in the existing lab.

## Notes on evidence

- The tool conducts two bounded linearizable GET attempts from the **surviving running container** after two stops, classifying only expected etcd timeout/no-leader results as minority unavailability. Docker command host timeouts and TLS/auth/network failures are **not** accepted as proof of quorum loss.
- Lack of a completed linearizable read is a bounded observation; the test does not independently prove the root cause of the failure nor global consistency guarantees.
- In the event of an exception it attempts to restart **both** original containers. Recovery is not guaranteed if the process terminates unexpectedly.
- Health after recovery verifies three read results and original membership IDs. No external fencing, no PostgreSQL promotion, no production claims.
