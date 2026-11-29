# Phase 92 — isolated backup and restore validation

Implements two explicitly separated operations and independent post-restore
verification:

- `snapshot`: allowlisted `etcdctl snapshot save` from a dedicated sidecar on
  the **existing private** Phase87 Docker network; source is never stopped or
  modified. Snapshot capture writes only into a new Phase92 workspace.
- `restore`: allowlisted offline `etcdutl snapshot restore`, then starts a new
  one-node etcd with fresh mTLS on a **different internal-only** Docker network,
  no public ports, no external fencing or PostgreSQL promotion.
- `verify-live`: checks source snapshot SHA-256, scoped Phase90 key and value
  digest from restored cluster, and that restored cluster ID differs from source.
- `validate`, `rehearse`: strictly local, no Docker.

**Warning**: Full snapshot includes whatever secrets exist in the source key
space, is not encrypted at rest, and must never be uploaded. Restore data and
keys also remain locally for audit; no automatic cleanup is implemented.

The source project is `prooflayer-phase87-disposable`. All restore entities
use `prooflayer-phase92-restore-<random>` names. A successful single-member
restore proves neither three-host HA nor data recovery after physical storage
loss. `HA/RTO/RPO=NOT_PROVEN`, `PRODUCTION=BLOCKED`.

See `PHASE92_START_HERE.md` for PowerShell commands.
