# Phase 80 safety and evidence model

- Offline `validate`: strict three-voter topology checks.
- Offline `rehearse`: fresh synthetic Ed25519 evidence from 3 simulated etcdctl responses, with tamper/duplicate/pin/staleness rejection. No socket, no etcd.
- `collect`: strictly read-only etcdctl client of an **existing** etcd deployment; requires explicit opt-in and operator-provided certificates. Captures one endpoint status and membership view. Avoids credential leaks in errors and reports.
- `assess`: verifies signed receipts against **pretrusted** Ed25519 public key hashes and a three-voter topology. Does not assert host independence, network availability, quorum tolerance, or HA.
- Synthetic fixtures must **never** be presented as real etcd results.
- The topology's fault-domain fields are configuration assertions, not hardware attestation. SHA-256 signatures ensure byte integrity with a trusted pinned key only; they cannot establish key provenance by themselves.
- Production remains BLOCKED, Fencing NOT_EXECUTED, HA/RTO/RPO NOT_PROVEN.
