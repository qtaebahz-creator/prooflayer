# Phase36 controlled fallback: Nginx reverse proxy candidate

This is NOT a Caddy patch. It is an architectural fallback experiment that avoids the Go-based go-jose/v3 dependency in the reverse proxy. Upstream Nginx still requires its own Trivy review. The Caddy baseline and prior Phase36 Dockerfile are kept unchanged.

Run from ProofLayer_Phase36 directory on Windows with Docker Desktop and Trivy installed:

```powershell
$env:PYTHONPATH = "src"
python -m unittest tests.test_phase36_nginx_candidate -v
docker build --no-cache -f phase36-nginx/Dockerfile.nginx-candidate -t prooflayer-phase36-nginx:test .
python scripts/run-phase36-nginx-candidate.py --ack-disposable --ack-local-scan
```

If the live Trivy scan returns any HIGH, CRITICAL, or UNKNOWN, the disposable integration does not run. Scan JSON is not suppressed.

Runtime reuses Phase32's full disposable auth, tenant A/B isolation, HTTPS, PostgreSQL RLS, backup/restore and outage tests, but swaps only the proxy Docker image. It does not contact production PostgreSQL, uses tmpfs and loopback-only HTTPS, and cleans up after itself.

**Limitations:**
- Nginx is a different proxy, not a drop-in production replacement for Caddy.
- Validate reverse proxy headers, upstream timeout, TLS behavior, certificate rotation, logging, websockets and operational details before any deployment.
- Nginx binary/package vulnerabilities are evaluated live, not assumed absent.
- Base image is currently a mutable tag, not an approved digest pin; pin reviewed resolved digest before release.
- The project's production gate stays BLOCKED regardless of experimental outcome.
