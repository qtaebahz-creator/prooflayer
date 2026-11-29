# Phase 76 — Evidence and metrics implementation

`metrics.py` makes **unsafe proof claims fail closed**: it requires all four modes, per-mode finite timings, proper pre/post/delay semantics, and one winner plus seven replay denials from eight independent processes. The SHA-256 chain protects local report consistency only. Repeated proxy containers are recreated between attempts; all etcd keys are distinct per attempt.

`milestones/phase76/compose.yml` retains the Phase 75 etcd topology, internal-only Docker networking, mTLS and RBAC. `scripts/phase76-container-probe.py` measures the actual call interval and range-RPC interval using a monotonic clock. `scripts/run-phase76-trials.py` performs Docker bootstrap and cleanup, repeated probes, chain validation, metrics aggregation, then a fresh-token quorum failure and after-recovery check.

No production or multi-host claim follows from a successful single-host trial.
