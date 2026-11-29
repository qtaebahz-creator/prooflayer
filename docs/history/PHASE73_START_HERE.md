# ProofLayer — Phase 73 Candidate (2026-11-13)

## Scope
Phase 73 is an **isolated one-Docker-host etcd v3 laboratory** built from the confirmed Phase 72 Fix5 baseline. It does not test physically independent failure domains and **cannot authorize real fencing or PostgreSQL promotion**.

### What is new
- A **separate recovery probe process** (new `docker compose run` instance) independently reconstructs a deterministic lab-only signed envelope and verifies the previously consumed record after recovery, rejecting replay.
- A dedicated **session container** obtains an etcd RBAC authentication token *before* quorum is lost. The token lives only in container tmpfs, is reused in a new process through a TLS-verified connection, and allows attempting a linearizable KV read and CAS write while the majority is unavailable. The report records actual gateway invocation, not merely intent.
- Reconciles a real etcd transaction after an **application-layer injected reply loss**; this is **NOT** a packet drop on the network and must not be described as such.
- Security constraints inherited from Phase 72: mTLS, scoped RBAC, internal-only Docker network, no host ports, fail-closed, Trivy before use, automatic deletion of disposable containers, volumes and laboratory certificate files.

### Windows PowerShell (inside `ProofLayer_Phase73`)

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase73_recovery.py" -v
python scripts/run-phase73-recovery.py validate
Get-Content "phase73/local-reports/phase73-decision.json" -Raw
```

**Optional, destructive to the newly created *disposable laboratory only*.** Requires Docker Desktop, Trivy, and previously verified local images `prooflayer-etcd:patched-v2` and `prooflayer-phase58-client:lab-v1`. The command stops two disposable etcd nodes, restarts them, and deletes its own Docker project volumes. Do not use on shared/prod infrastructure.

```powershell
python scripts/run-phase73-recovery.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-stop-lab-etcd-majority `
  --ack-delete-lab-volumes
Get-Content "phase73/local-reports/phase73-decision.json" -Raw
```

**Expected only if real Docker rehearsal succeeds:**

```
PASS PHASE73_BEFORE_SECURITY_LAB
PASS PHASE73_DURING_SECURITY_LAB
PASS PHASE73_AFTER_SECURITY_LAB
PHASE73_RECOVERY_LAB: PASS
PHASE73_HA: NOT_PROVEN
PRODUCTION: BLOCKED
```

Inspect JSON, not only terminal output. In particular, `during.kv_read_attempted` and `during.kv_write_attempted` must both be `true`, as well as blocked results. `after.separate_client_process`, `after.replay_rejected_after_restart`, and `after.rbac_outside_prefix_denied` must all be `true`. A failure is never evidence of production HA.

### Important limitations
- **All three etcd instances are on one Docker host** (single failure domain).
- Test signing keys are derived deterministically from a disposable run ID, which is **not** a secure signing-key lifecycle or independent attestation. This method is solely for cross-process reproducible test vectors.
- RBAC bearer tokens live in temporary container storage, not a hardened secret manager.
- Client restarts are **fresh processes**, not a forced kernel crash/host power loss.
- Losing an application response *after the real etcd transaction returns* is not the same as a real TCP/HTTP response packet loss. The latter is not tested.
- etcd peer certificates and server certificates are lab-only and shared across lab nodes; a production deployment needs distinct node identities, independent hosts, secret management, renewal and true fencing.
- `ha: NOT_PROVEN`, `rpo_proven: NOT_PROVEN`, `production: BLOCKED` regardless of simulation outcome.

### Evidence reviewed and next stage
Phase 72 Fix5 was confirmed on user Windows: 50/50 tests PASS; secured etcd Docker lab before/during/after PASS. Its `during` stage blocked at authentication and **did not attempt KV**; Phase 73 explicitly targets that gap.

Next once verified: Phase 74 can plan transport-level response-loss experiments and hardening of attested multi-host failure domains, without pretending that lab tests prove production safety.
