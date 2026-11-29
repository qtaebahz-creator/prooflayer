# ProofLayer Phase64 — Strict synchronous standby-loss and degraded availability

**Candidate / disposable laboratory only. Production BLOCKED; HA NOT_PROVEN.**

Phase64 builds on the Phase63 verified baseline. It runs separately isolated **strict** (`synchronous_mode=true`, `synchronous_mode_strict=true`) and **relaxed** (`synchronous_mode=true`, `synchronous_mode_strict=false`) trials. Each trial uses private network, 3 etcd nodes, 2 Patroni nodes, proxy and HTTP. The application baseline, RLS and initial authentication checks are reused.

Each trial validates that PostgreSQL actually designates the standby as synchronous (`synchronous_standby_names`, `pg_stat_replication.sync_state=sync`) and verifies Patroni's effective dynamic configuration. It then kills **only the disposable standby** with SIGKILL and attempts one unique PostgreSQL INSERT through psql. In strict mode, the harness must *observe* the transaction blocked in PostgreSQL on wait_event `SyncRep` and not have received its acknowledgement; when the standby returns, the pending COMMIT must finish and the row must exist exactly once on both nodes. In relaxed mode, Patroni may allow the commit to complete while the standby is absent, demonstrating degraded durability; the harness requires a successful acknowledgement during the absence and later recovery to a synchronous standby.

**These observations are not RPO or production HA guarantees.** Losing one synchronous standby is different from losing the primary. There is no independent fencing, multi-host quorum, public TLS trust, or comprehensive network-partition testing. Potential errors cause BLOCKED and are kept in the per-trial report; no false fallback. The first failed trial stops the comparison batch. Trials may be slower in strict mode due to the intentional blocked COMMIT.

## PowerShell (from inside ProofLayer_Phase64)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase64_standby.py' -v
python scripts/run-phase64-comparison.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images `
  --trials-per-mode 1
Get-Content 'milestones/phase64/local-reports/phase64-decision.json' -Raw
```

The inherited flag `--ack-kill-lab-primary` acknowledges fault injection from prior runners; Phase64's new experiment **kills the standby, not the primary**. It still requires all five safety acknowledgements and deletes only individually scoped disposable resources. The images used must already exist from Phase61 and be scanned by Trivy. For a larger comparison, rerun `--trials-per-mode 2` only after one strict and one relaxed trial succeed. `PRODUCTION: BLOCKED` remains mandatory.
