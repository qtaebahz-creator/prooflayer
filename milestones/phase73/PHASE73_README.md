# Phase 73: Independent Client Recovery & Secure Consensus Failure Injection

Design and experimental implementation:

1. `scripts/phase73-container-probe.py`: a reproducible signed disposable simulated evidence, with real etcd CAS and application-level dropped response after a confirmed commit; independent recovery via a separate new client process.
2. `scripts/phase73-session-probe.py`: pre-authenticates before majority loss and stores a bearer token only in the disposable session container's private tmpfs; later initiates **actual** KV HTTP requests via HTTPS with the existing token even when no quorum.
3. `milestones/phase73/recovery.py`: strict session-token binding/permissions, reconstructed test evidence and fail-closed direct-KV probe. No external fencing.
4. `scripts/run-phase73-recovery.py`: safe consent gates, scanned Docker images, isolated Docker Compose, teardown and machine-readable report.

Only the Docker rehearsal can prove real etcd and mTLS execution for this phase. Offline validation is not operational proof.

Read `PHASE73_START_HERE.md` for commands and limits.
