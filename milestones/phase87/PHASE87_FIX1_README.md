# Phase 87 Fix 1 — Permanent Entrypoint + Non-destructive Plan Repair

Fixes original Compose generator: each etcd service uses `entrypoint: ['/usr/local/bin/etcd']`, so positional `--name=...` flags remain in `command` and are passed to the executable rather than incorrectly executed as an executable themselves.

Adds `repair-existing` CLI with safe preview and explicit `--apply --ack-disposable`. Accepts only the untouched original v1 Compose or the exact manually fixed v1 Compose with the legacy manifest digest. Validates TLS and data directory presence without requiring empty data. Makes two plan-only backups and rewrites Compose and manifest digest; does not touch TLS, data, Docker, or running containers. A fresh lab has the entrypoint from the beginning.

Improves safe Docker Compose error reporting; preserves fail-closed gating and existing Phase 87 behavior. The single-host Docker lab still cannot demonstrate independent physical hosts, fencing, or production HA. Windows operator has independently demonstrated live baseline for the prior manually patched lab. Package author has run local unit tests only.

See `PHASE87_FIX1_START_HERE.md` at project root.
