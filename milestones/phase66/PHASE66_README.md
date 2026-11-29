# Phase 66 — Multi-Host Fencing Architecture & Failure-Domain Validation

**Architecture-design gate only. No real multi-host deployment or independent fencing was performed.**

The Phase 65 disposable Docker network-partition rehearsal (single host) was verified by the user. Phase 66 preserves the complete previous project and adds an explicit **proposed** three-failure-domain deployment design and a fail-closed architecture validator. A `PASS` on the new validator means **only** that the proposed JSON satisfies design-policy checks. It cannot prove actual host independence, certificate validity, fencing execution, RPO/RTO, or absence of transient split brain.

## Reference architecture

- Three logical hosts in three distinct failure domains; three voting etcd members, one per domain.
- Two independent Patroni/PostgreSQL nodes on two different hosts with non-shared dedicated writable storage. A production deployment should assess additional replica placements, recovery capacity and geographical / latency constraints.
- etcd peer/client mTLS, authenticated encrypted Patroni REST, least-privilege network access, certificate lifecycle management.
- Independent cloud/hypervisor/out-of-band power fencing **proposed, not implemented**. Before authorizing a replacement writer in a hazardous partition, require an auditable confirmation of fencing the former writer. Ambiguous fencing outcome is a **hard stop**. A production implementation must integrate this gate into the failover controller; this phase supplies only the policy specification.
- `fencing.mechanism` is a **design selection**, not a working command, secret, API endpoint, or existing controller.
- A proxy must never route writes to a node until a verified leadership decision and required fencing policy are satisfied. Phase 57 proxy is an isolated lab example, not production-grade proof.

## Failure-domain acceptance matrix

`milestones/phase66/failure-matrix.json` describes eight pending tests, including quorum loss, stale-primary isolation, ambiguous fencing acknowledgement and rejoin. They are **not executed** by this phase. Actual testing must use explicitly authorized, disposable independent hosts and documented scope/safety procedures.

## PowerShell / Python

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase66_architecture.py" -v
python scripts/run-phase66-validation.py validate
Get-Content "milestones/phase66/local-reports/phase66-decision.json" -Raw
```

Optional validation of a revised proposed topology:

```powershell
python scripts/run-phase66-validation.py validate --topology milestones/phase66/proposed-topology.json
```

No Docker, cloud, network, fencing or power operations are performed by these commands. Do not confuse `architecture_validation=PASS` with `HA=PASS`.

## Mandatory blockers to production

1. Provision at least three **real independent** failure domains and record verifiable physical placement.
2. Install and test etcd peer/client mTLS plus Patroni REST TLS and authorization.
3. Integrate external fencing into the decision path and run controlled power-off tests, including unknown/timeout outcomes.
4. Test quorum loss, both sides of asymmetric network partitions, stale-primary writes, and reconciliation after rejoin.
5. Collect continuous concurrent-writer evidence, durable acknowledged-write logs and RPO/RTO distributions.
6. Record security review, operational runbooks, backups/restores and rollback authority.

Until completed: `RPO: NOT_PROVEN`, `HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.
