# ProofLayer Phase63 — Synchronous replication and multi-trial RPO comparison

**Candidate, not verified in Docker. Production BLOCKED; HA NOT_PROVEN.**

This experiment copies the operational Phase62 failover scenario into independent, uniquely named, fully disposable trial projects. It performs a default of **two asynchronous and two synchronous** trials. Every trial scans immutable local image identities, starts a private three-etcd/two-Patroni/HTTP stack, checks HTTP sessions, event chains, forced RLS, tenant boundaries and safe retries, and fails closed on any unexpected response.

In the **asynchronous** trial, `synchronous_standby_names` must be empty. In the **synchronous** trial, the script PATCHes Patroni dynamic configuration to `synchronous_mode=true`, `synchronous_mode_strict=false`, `synchronous_node_count=1`, then confirms the *effective* PostgreSQL `synchronous_standby_names` is non-empty and the `pg_stat_replication.sync_state` of the actual replica is `sync`, before writing the durability sample. A failed configuration **blocks** the trial, never silently falls back to asynchronous. `synchronous_commit` is verified as on (or stronger).

In each trial the runner performs 8 preverified writes and 8 additional acknowledged writes, captures WAL replay-gap byte snapshots, kills only its uniquely scoped primary, and reconciles recovered acknowledged IDs. It additionally executes the Phase61/60/59 checks. A negative observed loss count is impossible, and loss of preverified rows blocks the trial. Observed loss of *unverified* rows is reported, not falsely presented as success in durability.

**Key limits:** This remains single-host, synthetic, asynchronous/synchronous lab-only, with a two-node Patroni topology and no external fencing. In Patroni's `synchronous_mode_strict=false`, losing the only synchronous standby may temporarily permit writes without synchronous assurance. The experiments do not establish RPO=0, a maximum lag, or production HA. Four trials cannot provide a statistical RPO guarantee. `rpo_seconds` stays null; WAL byte gap is not elapsed lag time.

## PowerShell instructions (disposable lab only)

Run from the inner `ProofLayer_Phase63` folder, with Docker Desktop Linux, local image tags from Phase61, and Trivy available. There are no published host ports. All five acknowledgements are mandatory; trials kill only an isolated primary and delete only trial-scoped Docker volumes.

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase63_replication.py' -v
python scripts/run-phase63-comparison.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images `
  --trials-per-mode 2
Get-Content 'milestones/phase63/local-reports/phase63-decision.json' -Raw
```

Reports for each run are `milestones/phase63/local-reports/<batch>-<mode>-<trial>.json`; the aggregate is `milestones/phase63/local-reports/phase63-decision.json`. If the first trial fails the batch stops, preserving the available diagnostic report. Do not interpret a missing synchronous report as a successful comparison.

## Next phase

Phase64 should cover strict synchronous standby-loss behavior, degraded write-availability policy, clocked sample latencies, repeatable fault-timing sweeps, and independent-host/fencing validation. `PRODUCTION: BLOCKED` remains mandatory.
