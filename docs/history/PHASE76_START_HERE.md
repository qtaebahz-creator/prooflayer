# ProofLayer Phase 76 — Repeated Fault Trials, Recovery Metrics & Evidence Integrity

**Candidate only — Docker proof must be executed on the user's Windows machine.**

This is an isolated **single-Docker-host** proof exercise derived from verified Phase 75. It does not enable any real fencing, promotion, independent hosts, production use, HA or RPO/RTO claims.

## What is new

- `--trials N` for N=2..10 (default **3**). Each trial uses a new disposable alphanumeric scenario ID and forcibly recreates the three fault proxies to avoid reusing their one-shot state.
- Each trial exercises `pre`, `post`, `delay`, and **8-process replay stress** against actual etcd when `rehearse` runs.
- Fail-closed validation verifies scenario outcomes. A valid trial requires **1 accepted and 7 rejected** stress outcomes, and every outcome forbids promotion.
- Each probe uses `time.perf_counter_ns()` to capture **end-to-end mode elapsed** and **direct etcd reconciliation range RPC** times in milliseconds. The runner measures elapsed duration from Docker start of the stopped quorum members to an independent `after` process passing.
- Per-trial SHA-256 chained JSON evidence, including the previous trial hash; verify the chain *within the report*. This is **not** signed, independently anchored, tamper-proof, or production audit attestation.
- Aggregated descriptive metrics: min, mean, median, nearest-rank p95, max. Three trials are statistically insufficient to establish any service-level guarantee.

## Windows PowerShell — run from `ProofLayer_Phase76`

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase76_trials.py" -v
python scripts/run-phase76-trials.py validate --trials 3
python scripts/run-phase76-trials.py rehearse --trials 3 `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "phase76/local-reports/phase76-decision.json" -Raw
```

Runtime prerequisites are exactly those of Phase 75: functional Docker Desktop, preexisting lab Docker images `prooflayer-etcd:patched-v2` and `prooflayer-phase58-client:lab-v1`, and Trivy. In the development environment used to produce the archive **Docker/Trivy are not present**; only local tests and offline validation were executed.

The `rehearse` command creates and destroys **only its own disposable Compose project** and `phase74/runtime-certs` (it refuses to overwrite an existing cert directory). It stops two **lab** etcd containers. Do not run against production data or shared Docker projects.

## Acceptance criteria

- `status=PASS`, `errors=[]`, `secure_docker_lab=PASS`.
- `trials` has 3 distinct records (or N specified) with `pre/post/delay/stress` each `PASS`.
- `integrity.verified=true`; each record includes a matching SHA-256 linked to its predecessor.
- Every stress: `accepted=1`, `replay_rejected=7`, `independent_processes=8`.
- `during` direct KV read/write attempted and both blocked; `after` independent process replay denied.
- `metrics` contains elapsed and reconciliation-range RPC timing distributions, **not production RTO**.
- `ha=NOT_PROVEN`, `rpo_proven=NOT_PROVEN`, `rto_proven=NOT_PROVEN`, `production=BLOCKED`.

**Technical boundaries:** One Docker host; one-shot TLS-terminating fault proxy; no raw network packet drop, external fencing, physical node failure, multi-host HA, or independent attestation. No true end-to-end production RTO/RPO measurement. Report times include test harness overhead and do not imply production guarantees.
