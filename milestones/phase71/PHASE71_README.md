# Phase 71 — Consensus-Backed Replay Registry & Quorum-Failure Validation

**Fix1 candidate.** Single-host, disposable, local Docker lab. No live fencing, no promotion, no multi-host HA guarantee. `PRODUCTION: BLOCKED`; `HA: NOT_PROVEN`.

## Scope and mechanism

- Uses the existing `prooflayer-etcd:patched-v2` image to start **three real etcd v3 members** in a *unique Docker Compose project* and a private `internal: true` network with **no published host ports**.
- Uses the etcd v3 JSON gateway (`/v3/kv/txn`, `/v3/kv/range`) for atomic conditional consumption. Two keys, one for `nonce` and one for `request_id`, are compared against `VERSION=0` and written **together in one Txn**. Values bind the evidence digest and simulation audience.
- Verifies Phase 69 Ed25519 simulated evidence **before** any registry mutation; untrusted, tampered or wrong-audience evidence never reaches the registry.
- Exercises concurrent consumers, loss of two etcd peers (no majority), recovery, and replay denial afterward.
- Simulates the lost acknowledgement after a successful Txn in unit tests. Reconciliation performs a *linearizable read only* and returns `CONSUMED_OBSERVED_NO_AUTHORIZATION` or `BLOCK_UNAVAILABLE_OR_UNKNOWN`; it cannot authorize a real promotion.
- **This is an unencrypted, unauthenticated single-host lab.** A real consensus registry would additionally require independent failure domains, mTLS/RBAC, secured cluster admission, external key attestations, external fencing, operator approvals and proper recovery procedures.

## Windows PowerShell

Open PowerShell at `ProofLayer_Phase71` after extracting the ZIP:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase71_consensus.py" -v
```

**Before running the following rehearsal**, ensure Docker Desktop is operational and these images (from earlier ProofLayer phases) are available: `prooflayer-etcd:patched-v2` and `prooflayer-phase58-client:lab-v1`. `trivy` must also be installed. This will stop two **disposable etcd lab containers**, destroy only the trial's project-scoped volumes, and create no host-published ports. Never use it on data you wish to keep.

```powershell
python scripts/run-phase71-consensus.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes `
  --scan-images
```

Read the report:

```powershell
Get-Content "milestones/phase71/local-reports/phase71-decision.json" -Raw
```

Expected lab output **only if all three stages succeed**: `PASS PHASE71_BEFORE_CONSENSUS_LAB`, `PASS PHASE71_DURING_CONSENSUS_LAB`, `PASS PHASE71_AFTER_CONSENSUS_LAB`, `PHASE71_CONSENSUS_LAB: PASS`. This has NOT been run against Docker in the build environment.

## Acceptance and limitations

- Unit tests prove the offline model and rejection behavior, **not** correctness of the real etcd gateway.
- Three separate stages must pass on Windows/Docker. The `during` stage must reject reads and writes when two members are stopped; the `after` stage must read a prior committed record and reject a replay.
- Lost-response tests are modeled by the fake transport. They do **not** establish end-to-end HTTP lost-ACK behavior against an actual etcd cluster in this stage.
- Does not prove an exactly-once external fencing action, multi-host HA, RPO=0, mTLS, RBAC, or production availability. `production_ready` is always `false`.
- Acknowledgment flags authorize **only the isolated lab**, not any real fence or destructive action against non-lab hosts.

## Fix1 (Windows Docker)

The initial Windows rehearsal failed before its first probe with `ModuleNotFoundError: cryptography` because the base `prooflayer-patroni:patched-v2` image lacks that package. The probe now uses the previously built `prooflayer-phase58-client:lab-v1` image containing the separately reviewed, offline Ed25519-capable cryptography wheel. This image is scanned by Trivy and validated with a `docker run --network none` cryptography smoke check **before** starting the disposable etcd services.

The Python Docker-command wrapper now explicitly decodes UTF-8 with replacement for undecodable diagnostic bytes. This removes Windows `cp1252` `UnicodeDecodeError` in output-reader threads; it does not silently make a failing Docker command pass.

**This Fix1 has not been verified on the user's Docker Desktop.** The initial Phase71 consensus lab remains `BLOCKED` until all before/during/after stages pass. The Phase58 client image must exist locally; do not pull unknown substitutes.
