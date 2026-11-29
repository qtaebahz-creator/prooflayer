# ProofLayer Phase 36 — experimental Caddy build and actual candidate regression

**STATUS: UNVALIDATED EXPERIMENT. NOT A SECURITY FIX UNTIL IT BUILDS, PASSES Trivy AND PASSES LIVE REGRESSION. PRODUCTION BLOCKED.**

The Caddy v2.11.9 original `modules/standard` pulls `go.step.sm/crypto/jose` and `go-jose/v3` into the linked binary. `go-jose/v3` has no patched release for CVE-2026-116587 as of 2026-11-10. Updating to crypto v0.92.0 alone breaks smallstep/certificates v0.30.2. This phase *experiments with a minimal module build* for ProofLayer's strictly local HTTPS/reverse_proxy/gzip/headers configuration. It intentionally does NOT install or configure Caddy's PKI features, or claim equivalence with standard Caddy. **The minimal build may fail** due to hidden imports or missing Caddyfile directives. If so, keep old image and BLOCKED status and provide the full log.

The Dockerfile pins the upstream Caddy tag AND checks the source commit ID (recorded from the user's original Caddy build). It rejects any linked `go-jose/v3` import in `go list -deps .`, and never calls `trivy --ignorefile` or rewrites an ignore list. Existing tested images remain untouched. Trivy is checked again by Phase35 candidate gate after build. The baseline remains proven for disposable tests, but with 1 HIGH Caddy finding.

## Windows PowerShell instructions (from ProofLayer_Phase36)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q

docker build --no-cache -f milestones/phase36/Dockerfile.caddy-minimal-candidate -t prooflayer-phase36-caddy:test .
```

If building fails, **do not run the subsequent commands**; return the build error. If building succeeds:

```powershell
python scripts/run-phase36-candidate.py --ack-disposable --ack-local-scan --source-revision 0d98caea58f794f88e709b1bef2880996a471bca
```

Results are saved under `milestones/phase35/local-reports/` and `milestones/phase36/local-reports/`, and do not authorize production. The candidate runner checks image SHA, calls the existing Phase35 Trivy gate without suppressions and, *only after a pass*, runs the actual Phase32 isolated HTTPS/tenant A+B/RLS/backup test with a Compose override setting the proxy image to the candidate. The default Phase32/34 commands still use known baseline image and are unchanged when no Phase36 flags are supplied. No host database or production migration is used. If the build or tests fail, no claim of remediation is made.

## Review checkpoint
- PASS requires candidate build + `go list` import guard + Trivy 0 HIGH/CRITICAL/UNKNOWN + required module list + full HTTPS/tenant/RLS/backup runtime regression.
- MEDIUM findings require owner review.
- Side effects of removing standard Caddy modules need explicit manual review before any deployment.
- Production approval remains BLOCKED until independent authorization and signed provenance review.
