# Phase95 implementation notes

- `offhost.export` validates source workspaces against the prior Phase94 audit,
  copies only `snapshot.db` and `snapshot-evidence.json` exclusively to a new
  directory, performs SHA256 read-back, and writes a self-sealed manifest.
- `offhost.verify_export` checks manifest, path, SHA256, snapshot identity.
- `offhost.retrieve` makes another exclusive workspace copied from the export,
  verifies hashes, and persists a sealed retrieval receipt.
- `offhost.restore` delegates to Phase92's new isolated TLS/etcdutl restore;
  `offhost.verify_live` checks the scoped retained Phase90 key, compares
  independent cluster identity, and emits a report.
- `offhost.readiness` keeps off-host DR and production gates closed, even on PASS.
- No file deletion, automatic pruning, staging into existing restore directory,
  or modification of the original etcd cluster.
- Exported snapshots and restore private keys are sensitive; user must ensure
  encrypted, access-controlled storage and retain evidence offsite separately.
