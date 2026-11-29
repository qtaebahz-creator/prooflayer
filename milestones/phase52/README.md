# ProofLayer Phase 52 — isolated manual PostgreSQL failover rehearsal

This is a **single-host, synthetic-data drill** for PostgreSQL 16 asynchronous streaming replication, never production HA.

## Windows PowerShell (inside ProofLayer_Phase52)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase52-ha.py rehearse --ack-disposable --ack-local-scan --ack-fence-primary
Get-Content milestones/phase52\local-reports\phase52-decision.json -Raw
```

**Preflight:** Docker Desktop, Trivy, and the already locally built
`prooflayer-phase32-postgres:patched` image with its recorded Phase47 image identity.
Trivy must show zero HIGH/CRITICAL/UNKNOWN findings. No access to Phase50 keys/backups required.

The script creates a uniquely named Docker internal bridge network and two
named Docker volumes. All database records are synthetic. It creates a
streaming standby with `pg_basebackup -R`, waits for WAL receiver streaming,
checks forced RLS on the standby, and confirms a synthetic acknowledged marker
on the standby. It proves the guard rejects premature promotion, explicitly
SIGKILL-fences the primary, promotes the standby and confirms writable state
and tenant isolation. It cleans up only its own randomly named resources.

The `rto_seconds` value is a **local manual drill duration**, not an
end-to-end application RTO. The `preverified_marker_replicated` field is not
proof of a zero-second RPO; asynchronous replication may lose unreceived
commits on real failures. A single Docker host cannot provide independent
fencing, quorum/witness, HA failover or resilience to host outages.

**PRODUCTION: BLOCKED** until multi-host witness/quorum/fencing, orchestrated
failover, client reconnection, multi-AZ topology, operational runbooks,
production encrypted backup/restore and independently measured SLOs are tested.

Security notes: Synthetic passwords are randomly generated and local Docker
administrators can see some environment values. The bridge uses `--internal`,
no host ports are published, and all volumes/containers are disposable.
Do not run this drill on production hosts or attach existing volumes.
