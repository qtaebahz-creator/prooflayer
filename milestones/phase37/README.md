# ProofLayer Phase37 — Hardened Nginx disposable staging gate

Phase36 was demonstrated with the correct Nginx image running, but the test config trusted unverified `X-Forwarded-For` client data. Phase37 tightens the forwarded-header trust boundary and adds live image/config inspection during the **same** disposable PostgreSQL+HTTPS/RLS regression. It retains prior components and phase36 tests. It DOES NOT certify production safety.

### Windows PowerShell (run from ProofLayer_Phase37)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q

docker build --no-cache -f milestones/phase37/Dockerfile.nginx-candidate -t prooflayer-phase37-nginx:test .
python scripts/run-phase37-disposable.py --ack-disposable --ack-local-scan
```

### What is independently checked

1. Actual running proxy image ID equals the just-scanned Phase37 image ID and remains the same after the test.
2. Actual running Nginx configuration (`nginx -T`) contains secure TLS and forwarded-header rules. No fake `PASS` based only on source text.
3. Trivy has scan Results and no HIGH/CRITICAL/UNKNOWN findings (MEDIUM tracked rather than concealed).
4. Same isolated disposable two-tenant HTTPS, auth, session, backup/restore, forced RLS and database outage tests as Phase36.
5. Existing Caddy image and configuration remain available as rollback; there is no rollback to a known-insecure Caddy for production.

### Limitations and release blockers

* `FROM nginx:stable-alpine` is still a **mutable** upstream reference; rebuilds may differ. Pin and review an upstream multi-arch manifest digest for production; local image ID is not a replacement for registry digest.
* A local Trivy PASS does not prove absence of all defects, cannot certify exposure of underlying Nginx build, and does not close medium severity risk `CVE-2026-4738` if it persists. Review risk details and update patched base when available.
* Validate additional controls before any deployment: TLS policy on real hostname, certificate provisioning/rotation, external ingress, observability, rate/DoS limits, backup recovery runbook, hardened runtime permissions, disaster recovery and secrets management.
* Hardcoded localhost host reflects the loopback-only **disposable fixture**. Never deploy this exact configuration publicly.
* No persistent database accessed, no billing migrations applied, no external bindings.
* The prior Phase36 Nginx candidate's verified runtime-image injection was added to this release's scripts as well; the preceding assistant ZIP did not include the user's live PowerShell patch.

**Disposition:** `PHASE37_SECURITY: PASS` plus `PHASE37_RUNTIME: PASS` is a disposable environment milestone only; `PRODUCTION: BLOCKED` is mandatory.
