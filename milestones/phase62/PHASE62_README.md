# ProofLayer Phase 62 — Asynchronous Durability and RPO Observation

**Status: CANDIDATE (Windows Docker runtime not yet tested). Production: BLOCKED. HA: NOT_PROVEN.**

This extends the verified Phase61 Fix2 lab using the same internal-only Compose services, ephemeral credentials and Trivy gates. The two-member Patroni topology is single-host and **asynchronous**. No ports are published.

## Measurement contract

1. Validate that `synchronous_standby_names` is empty, and capture `synchronous_commit` (which does **not** by itself mean remote synchronous acknowledgement).
2. Insert 8 acknowledged records into a disposable `phase62_rpo_samples` ledger and observe them on the standby before SIGKILL (preverified cohort).
3. Insert another 8 acknowledged records without waiting for standby replay (unverified cohort).
4. Sample primary `pg_current_wal_lsn()` minus `pg_stat_replication.replay_lsn` in **bytes** at two observation points. This is an observed gap, not a per-transaction replication delay in seconds.
5. Kill the isolated primary (same Phase61 experiment), await promotion, compare all 16 acknowledged IDs against the new primary, and report observed loss count (if any). Fail if any **preverified** record is absent or if unexpected IDs appear.
6. Continue the full Phase61/60/59 HTTP recovery, sessions, tenant isolation and rejoin checks.

### Claims and limitations

- `phase62_observed_lost_acknowledged_rows` is a **single-trial** count, not a measured worst-case RPO.
- `phase62_rpo_seconds` and `rpo_seconds` intentionally remain `null`: sample timing cannot prove a general time-based RPO.
- `phase62_loss_observation=NO_LOSS_OBSERVED_IN_THIS_TRIAL` is **not** zero-data-loss proof.
- This does **not** exercise synchronous replication configuration or multiple independent hosts, and cannot establish production HA, maximum replication lag, or SLO compliance.
- If `OBSERVED_LOSS`, the measurement is still a successful *observation*, not a passing durability target. No data loss is hidden.

## Windows PowerShell

Run from the project root, only on a disposable Docker Desktop Linux environment with prebuilt/verified images from Phase61:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase62_rpo.py' -v
python scripts/run-phase62-rpo.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content 'milestones/phase62/local-reports/phase62-decision.json' -Raw
```

The rehearsal intentionally kills the **uniquely named disposable primary** and removes its uniquely scoped Docker volumes. Never run against real PGDATA or production. No new Docker image is needed: the runner reuses verified Phase61 image digests.

## Next: Phase63

Design a separately validated synchronous-replication experiment, multi-trial injected write timing, rate/lag histograms, explicit loss tolerance policies, and ideally independent hosts before claiming RPO/RTO service targets.
