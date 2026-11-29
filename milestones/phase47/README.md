# Phase47 Fix2 — Patched PostgreSQL candidate SBOM and integration

This fix keeps the Phase32/Phase44/Phase45/Phase46 historical image identity and signed evidence **unchanged**. The PostgreSQL candidate is isolated under tag `prooflayer-phase32-postgres:patched`; it is never substituted for the historical `:test` image. Only the *new* Phase47 runtime and SBOM chain uses `:patched`. This avoids false claims about the previously signed release.

The builder source is `milestones/phase47/Dockerfile.postgres-gosu-patched`; it intentionally follows the user's successfully tested gosu 1.19 rebuild with `golang.org/x/sys@v0.44.0`. Base tags and upstream git tag are NOT release-grade digest/source-commit pins: production remains BLOCKED. No Trivy exceptions are introduced.

1. Build candidate if missing: `docker build --no-cache -f milestones/phase47/Dockerfile.postgres-gosu-patched -t prooflayer-phase32-postgres:patched .`
2. Re-run Phase45 disposable and Phase46 sign/verify using external trusted key (see Phase47 initial instructions).
3. Run `python scripts/run-phase47-patched-integration.py --ack-disposable --ack-local-scan`. This runs the full HTTPS, tenant A/B, certificate rotation, pg_dump/restore, RLS and outage regression **with the patched PostgreSQL image**. Only local disposable containers; still requires Docker and Trivy.
4. Run `python scripts/run-phase47-sbom.py generate --trusted-public-key "$keyDir\trusted-public.pem" --ack-disposable --ack-local-scan`.
5. Run `python scripts/run-phase47-sbom.py sign --trusted-public-key "$keyDir\trusted-public.pem" --private-key "$keyDir\signing-private.pem"`.
6. Run `python scripts/run-phase47-sbom.py verify --trusted-public-key "$keyDir\trusted-public.pem"`.

The Phase47 source manifest covers the new Dockerfile and candidate test runner; the SBOM signed index includes the exact patched image ID and hashes the Phase47 integration decision report. No signing private keys are shipped.

Check `milestones/phase47/local-reports/` for reports. A scan finding of HIGH/CRITICAL/UNKNOWN aborts the gate. Production remains BLOCKED regardless of PASS.

### Fix 3 — Windows JSON evidence bytes
On Windows, `Path.write_text` translates LF to CRLF, while the SBOM index had
previously hashed LF-only bytes. Fix 3 writes exact UTF-8/LF bytes using
`Path.write_bytes`, ensuring the stored SBOM/Trivy evidence is byte-identical
to the bytes hashed in the manifest. No vulnerability-policy relaxation.
Use a fresh extracted folder for this fix because Fix 2 may have written
partial SBOM artifacts before it reported BLOCKED.
