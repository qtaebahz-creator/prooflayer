# Phase58 Fix1 (2026-11-12) — import dependency repair

The user's Windows Docker run succeeded in nine offline checks, built the client image,
ran Trivy (0 findings at requested HIGH/CRITICAL/UNKNOWN severities), and started the
Phase57 Patroni/proxy lab. It STOPPED before real repository operations because
`prooflayer.signing` requires `cryptography`, missing from `prooflayer-phase58-client:lab-v1`.
That failure is **not** a database failover or repository failure.

**Changes:** `phase58/Dockerfile.client` now installs Alpine `py3-cffi` (a dependency
of cryptography) and uses only the project-bundled `cryptography==50.0.2` musllinux
CPython abi3 wheel, verified against its pinned SHA-256. The build itself checks
imports of the actual ProofLayer package, repository classes and an Ed25519 sign.
The base Patroni image, Python 3.14, original repositories, migrations, and Phase57
recovery code remain unchanged. An extra offline test guards this image packaging.

The existing Phase58 runner does **not** automatically rebuild the image. Rebuild
under the same `prooflayer-phase58-client:lab-v1` tag from this Fix1 source and
rerun the mandatory Trivy scan before running `rehearse`. `apk add` requires
Alpine package repository access at build time. If the build fails due to network
or package version, do not bypass the smoke test or Trivy checks; return logs.

Windows PowerShell from the root of the **new** extracted Fix1 folder:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase58_application.py' -v
docker build --pull=false --progress=plain -f phase58/Dockerfile.client -t prooflayer-phase58-client:lab-v1 .
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN prooflayer-phase58-client:lab-v1
python scripts/run-phase58-application.py rehearse `
  --ack-disposable `
  --ack-security-scan `
  --ack-kill-lab-primary `
  --ack-delete-lab-volumes `
  --scan-images
Get-Content 'phase58/local-reports/phase58-decision.json' -Raw
```

Note: the rehearsal **kills a uniquely named disposable Docker database container**
and deletes that test project's volumes on cleanup. Never run it on production
or other databases. Only use disposable Docker Desktop Linux containers.

Expected if complete: `application_before=PASS`, `application_after=PASS`,
`application_rejoin=PASS`, `automatic_failover=PASS`, `rejoin=PASS`;
`ha=NOT_PROVEN`, `production=BLOCKED`, and `application_http_e2e=NOT_RUN`.
No Docker execution was possible in the Fix1 author's environment; these are
expected acceptance conditions, **not** claimed execution results.
