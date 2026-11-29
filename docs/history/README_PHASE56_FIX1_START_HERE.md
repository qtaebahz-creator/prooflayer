# ProofLayer Phase 56 — Fix 1: pip vendored SBOM findings

**Scope:** Remediation for the operator-observed 5 HIGH Trivy findings (msgpack 1.1.2, setuptools 70.3.0, urllib3 2.7.0). The Patroni virtual environment already contains urllib3 2.8.0, and pip show does not detect the other two as installed distributions. This matches the vendored dependency SBOM embedded in pip 26.2+: `pip/_vendor/bom.cdx.json`.

**Change:** After installing Patroni into `/opt/patroni-venv`, remove pip from that runtime venv using its standard uninstall routine, and assert that the pip package directory is absent. Retain all Patroni runtime dependencies. Do not disable Trivy, skip SBOMs, or ignore vulnerabilities. Rebuilding the image is required for upgrades.

**Windows PowerShell** (from `ProofLayer_Phase56`):

```powershell
$env:PYTHONPATH='src'
python -m unittest discover -s tests -p 'test_phase56_patroni.py' -v
docker build --progress=plain -f phase56/Dockerfile.patroni -t prooflayer-patroni:patched-v2 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-patroni:patched-v2
```

The runner and Compose manifest both reference `prooflayer-patroni:patched-v2`; they re-scan that exact image before launching. **Do not run until Trivy reports zero forbidden severities.**

Then, and only then:

```powershell
python scripts/run-phase56-patroni.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content 'phase56/local-reports/phase56-decision.json' -Raw
```

**Limitations:** Docker build and live HA checks were not executed by the authoring environment. `PHASE56_HA: NOT_PROVEN` and `PRODUCTION: BLOCKED`. Single-host lab, plain HTTP DCS, no independent fencing or application rerouting.

Reference: https://github.com/aquasecurity/trivy/discussions/11031
