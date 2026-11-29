# Phase 93: Portable snapshot copy and second isolated recovery

Entry point: `scripts/run-phase93-portability.py`.

- `validate`, `rehearse`: offline, never Docker.
- `transfer`: only read the existing Phase92 verified snapshot and evidence; copy bytes/metadata to a new exclusive directory, verify SHA-256. Do not copy old TLS keys.
- `verify-transfer`: offline checksum verification, never Docker.
- `restore`: calls the tested Phase92 isolated restore on the **new copied** snapshot; new network, new CA, new container; no original or Phase92 container modification.
- `verify-live`: read-only restored key verification plus independent cluster identity comparison; writes evidence file only.

The result does **not** establish off-host durability, fault-domain separation, external attestation, recovery from destroyed media, HA, RPO/RTO or production fitness. Snapshot is sensitive and unencrypted. No cleanup is automatic.
