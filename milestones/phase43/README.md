# Phase 43 — Non-root HTTPS + temporary TLS volume (disposable only)

Requires images built from prior phases, cryptography, Docker Desktop and Trivy.

The TLS private key is never copied into an image. A unique Docker volume is populated by a privileged, temporary staging helper running with no network and only CHOWN capability. The Nginx proxy runs as UID/GID 101:101 with read-only filesystem, cap_drop ALL and no-new-privileges. The isolated Docker volume is mounted read-only into the proxy; the private key is mode 0400 and UID 101.

**Not production-ready.** This validates only a disposable local fixture. It is not a production secrets management solution.

Run the full gate: `python scripts/run-phase43-disposable.py --ack-disposable --ack-local-scan` after building the image using the pinned base digest.

The regression checks HTTPS tenant A/B, sessions, origin, expired/revoked sessions, pg_dump/restore and RLS. Production remains BLOCKED.
