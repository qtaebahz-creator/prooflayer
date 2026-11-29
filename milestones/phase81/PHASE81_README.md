# Phase 81 — Signed Staged Read-Only Quorum Observations

**New files**: `milestones/phase81/evidence.py`, `scripts/run-phase81-quorum.py`, `tests/test_phase81_quorum.py`, and `PHASE81_START_HERE.md`.

- `validate` checks the planned topology offline.
- `rehearse --ack-disposable` exercises four simulated stages using 12 signed fixture receipts and negative security gates. No etcd or Docker is contacted.
- `collect-stage` optionally gathers *read-only* observations from a preexisting lab etcd using `etcdctl endpoint status` and `etcdctl get --consistency=l`, signed with the observer's existing Ed25519 key.
- `assess-live` verifies a complete 12-receipt set and all three operator-pinned signatures, consistent stages, cluster IDs and challenge. No physical independence or root cause is inferred.

**Prohibited**: automatic stop/restart/partition of remote etcd, membership mutation, `put`, fencing, production promotion. **Claims permanently withheld**: HA, RTO, RPO, production readiness.
