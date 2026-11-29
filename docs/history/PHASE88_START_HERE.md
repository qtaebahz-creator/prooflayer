# ProofLayer Phase 88 — Controlled Single-Follower Loss & Quorum Recovery

**Status: Candidate. The developer has NOT run the real Docker interruption.**

This is a **disruptive but tightly scoped, operator-initiated test** on the disposable
**single-Docker-host** Phase87 lab, not a three-independent-physical-host HA test.
It stops **one verified follower container**, tests linearizable reads through the
remaining two members, restarts the same container, then checks that all three
return with the same etcd cluster and member identities.

## Before you start

- Finish Phase87 Fix1 `repair-existing` and `verify` on the existing lab.
- Ensure Docker Desktop is up and all **three** Phase87 members are running.
- The lab must have no production workloads or other dependencies.
- Back up the lab if its experimental data matters to you. Do not use `down -v`.
- Keep certificates and private keys secret; never share `phase87-disposable-lab/tls`.
- **DO NOT** use a lab other than the disposable Phase87 project.
- This script rejects stopping whichever member is currently leader, so you may need to choose another `--target`. It does NOT stop a leader automatically.

## 1. Offline tests (no Docker)

From **ProofLayer_Phase88** in PowerShell:

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase88_quorum.py" -v
python scripts/run-phase88-quorum.py validate
python scripts/run-phase88-quorum.py rehearse --ack-disposable
Get-Content "phase88/local-reports/phase88-decision.json" -Raw
```

Expected: `Ran 36 tests OK`, `OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED`,
`PHASE88_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

## 2. Point to your EXISTING healthy lab (not the new extracted folder)

```powershell
$ExistingLab = "%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab"
$Compose = Join-Path $ExistingLab "compose.phase87.json"
python scripts/run-phase87-lab.py verify --lab-dir $ExistingLab
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
```

DO NOT run `prepare`, `start`, or `repair-existing` again on this healthy lab.

## 3. Review the scoped plan without touching Docker

```powershell
python scripts/run-phase88-quorum.py dry-run --lab-dir $ExistingLab --target etcd-a
```

`etcd-a` was a follower in a past observation. Leader can change at any time.
During the real run the tool obtains fresh statuses and **refuses stopping a
current leader**. If refused, run a dry-run and choose a current follower
(`etcd-a`, `etcd-b`, or `etcd-c`). Do not force a leader shutdown.

## 4. OPTIONAL DISRUPTIVE LIVE TEST: explicit operator action

**Stop and restart ONE disposable etcd member**. This is the first action that
changes running container state. Do not execute without accepting the temporary
loss of that member and ensuring the lab is disposable.

```powershell
$Report = Join-Path (Get-Location) "phase88-live-report.json"
python scripts/run-phase88-quorum.py run `
  --lab-dir $ExistingLab `
  --target etcd-a `
  --report $Report `
  --recovery-wait-seconds 45 `
  --ack-disposable `
  --ack-single-member-stop
```

The tool verifies the exact project, compose, image digest, container IDs,
3-member Raft voting membership and a healthy 3/3 baseline **before** it stops
the named **follower**. It then performs read-only linearizable queries on both
survivors, restarts the original target and verifies 3/3 recovery. It does not
change data, membership, certificates, Docker networks, or any other containers.
The `get` probe uses an intentionally missing key and does not save KV values.

On failure it **attempts** to restart that member, but process termination or
Docker failures can prevent recovery. Inspect the report and containers before
proceeding; automatic recovery is not guaranteed.

## 5. Recovery command (only if the specified member is still stopped)

```powershell
python scripts/run-phase88-quorum.py recover --lab-dir $ExistingLab --target etcd-a --ack-disposable
```

This command verifies all other members are running, refuses unknown services,
and requests start for the existing named container. It does not itself establish
healthy quorum; perform the following **read-only** check afterward:

```powershell
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
docker compose -p prooflayer-phase87-disposable -f $Compose exec -T etcd-a `
  /usr/local/bin/etcdctl `
  --endpoints=https://etcd-a:2379,https://etcd-b:2379,https://etcd-c:2379 `
  --cacert=/tls/ca.crt --cert=/tls/observer.crt --key=/tls/observer.key `
  endpoint status -w table
```

## Explicit limitations

- Tests happen on 3 **containers on one physical Docker host**, not 3 machines.
- No multi-host partitions, fencing, leader promotion, PostgreSQL failover,
  physical fault-domain independence, RTO/RPO or production suitability are proven.
- The script rejects a leader as the stop target. It never disrupts 2 members.
- No destruction, `docker compose down`, `docker rm`, or `docker volume rm`.
- `PRODUCTION: BLOCKED` and `HA: NOT_PROVEN` remain mandatory.

## Files

- `phase88/trial.py`: verified Docker scoping and read-only etcd evidence; one-follower controlled interruption
- `scripts/run-phase88-quorum.py`: offline and live commands
- `tests/test_phase88_quorum.py`: safety regressions
- `phase88/PHASE88_README.md`: test scope and provenance
