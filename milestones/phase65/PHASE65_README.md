# Phase 65 — Network Partition & Observed Primary Write Fencing

**Disposable single-host Docker laboratory only. HA NOT_PROVEN; PRODUCTION BLOCKED.**

Each trial uses a uniquely scoped Docker Compose project with three etcd members, two Patroni PostgreSQL nodes, internal primary proxy and app HTTP. It first verifies RLS and HTTP baseline, resolves the active primary and existing replication. It then **disconnects only that primary container** from the scoped internal Compose lab network while leaving its process running. The etcd quorum and standby remain connected. The harness observes promotion, checks that old primary is not writable via an explicit local PostgreSQL read-only/state probe, verifies the promoted primary accepts a write, reconnects the old primary only to its original network, and requires it to safely rejoin as a standby. Any unclear result is fail-closed. All cleanups are limited to disposable per-trial Compose resources.

**Limitations:** single Docker host, no real independent fencing, no physical network partition, no guarantee against transient split brain between discrete observations. This test must never be used to assert zero RPO or production HA. The `--ack-kill-lab-primary` flag is inherited safety acknowledgement from old runners; this runner does *not* SIGKILL the primary but disconnects its network.

## Run on Windows PowerShell

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase65_partition.py' -v
python scripts/run-phase65-comparison.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images `
  --trials 1
Get-Content 'milestones/phase65/local-reports/phase65-decision.json' -Raw
```

Do not run on any non-disposable Docker cluster. The runner removes only resources of its unique lab project. Before relying on production, separate infrastructure/network/fencing tests remain mandatory.


### Fix1 — fencing observation on PostgreSQL process state
The initial Windows rehearsal stopped at `phase65_old_primary_write_fencing`: SQL
was unavailable while a Unix-domain socket file remained. The socket alone
cannot prove that a postmaster process is accepting writes. Fix1 uses bounded
retries and PostgreSQL `pg_ctl status -D /var/lib/postgresql/data/pgdata`
to distinguish a definitively stopped server from an unresolved state. A
query reporting `pg_is_in_recovery()=false` still blocks immediately;
indeterminate `pg_ctl` results block after the deadline. This remains a
point-in-time single-host observation, NOT independent fencing or split-brain proof.
