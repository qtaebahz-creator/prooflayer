# ProofLayer Phase 34 — evidence integrity & exposure controls (LOCAL ONLY)

Phase33 Windows run confirmed 376 discovered tests (3 skipped), isolated tenant HTTPS/auth/RLS/backup/restore, and fresh Trivy: backend 0 findings, proxy 1 HIGH+3 MEDIUM, postgres 2 MEDIUM. **Not production ready.**

This phase adds a fail-closed offline check that raw Phase33 Trivy JSON matches the Phase33 decision, refuses stale (>24h) evidence, records SHA256 for scanned artifacts, and examines the *exact* phase32 disposable Caddyfile and Compose scope. It does **not** claim proof that CVE-2026-116587 is unreachable. Static config is not proof of production network topology. No automated risk exception is created.

From inside `ProofLayer_Phase34` in PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
python scripts/run-phase34-disposable.py --ack-disposable --ack-local-scan
```

Full runner reuses the already-tested Phase33 isolated Docker rehearsal, then performs a fresh Trivy scan, then checks evidence. Requires the **same existing local** Caddy/Postgres images; does not create or modify a production DB. A quick offline check (`python scripts/phase34_evidence_gate.py --ack-offline-evidence`) can run without Docker, but rejects evidence older than 24 hours and must not be mistaken for a fresh scan. The uploaded Phase33 evidence is historical; expect an expiration if not rerun.

Expected outputs: `PHASE34_DISPOSABLE_EVIDENCE: PASS` (if refreshed scan matches), `REACHABILITY: UNDETERMINED_STATIC_ONLY`, `PRODUCTION: BLOCKED`. Report: `milestones/phase34/local-reports/phase34-decision.json`.

Open issues: actual Caddy dependency patch not yet available; do not upgrade Smallstep crypto v0.92.0 alone because it breaks Smallstep certificates v0.30.2; Caddy image still has go-jose/v3 HIGH. Before production: upstream compatible patch, architecture-specific registry digests, verified source commit/SBOM, review MEDIUM findings, external staging security and threat testing, secret rotation, durable DB backup/rollback and authorized sign-off. Do NOT apply `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`. Never run `docker compose down -v`.
