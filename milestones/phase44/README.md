# Phase 44 — Disposable Secrets Lifecycle / Rootless TLS

This phase extends the **proven Phase43 nonroot Nginx image**; it does not replace or mutate production secrets.

- New local-only negative test rejects mismatched TLS certificate/private key before applying them.
- Privileged ephemeral staging helper is `--network none` and has CHOWN only; Nginx runs UID/GID 101 with `read_only`, `cap_drop ALL`, and a **read-only** private volume.
- Rotate to a second disposable TLS cert, verify the actual peer SHA256 and live authenticated session, then **restore the original pair in a `finally` block** and verify original fingerprint and session.
- Validate key mode 0400, UID 101 and absence of key or cookies in proxy log.
- Reuses Phase43 integration checks, backup/restore, RLS and outage behavior.

## Windows commands

Open PowerShell in `ProofLayer_Phase44`:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
python scripts/run-phase44-disposable.py --ack-disposable --ack-local-scan
```

Needs Docker Desktop, Trivy, cryptography, and locally built `prooflayer-phase43-nginx:test` from Phase43 with its immutable image ID. **No image rebuild is required unless missing.**

`milestones/phase44/local-reports/phase44-decision.json` gives evidence. All runtime tests use randomly named temporary Compose projects, tmpfs PostgreSQL and one-time Docker TLS volumes. Production remains BLOCKED. This is not proof of seamless zero-downtime renewal nor a production secrets manager.
