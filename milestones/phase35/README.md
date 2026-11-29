# ProofLayer phase 35 — Caddy remediation candidate qualification

**This release DOES NOT remediate CVE-2026-116587 and is NOT production ready.**

Phase34 Windows baseline: 388 tests (3 skipped), disposable HTTPS/tenant isolation/RLS/backup restore PASS. Trivy: backend 0 findings; Caddy 1 HIGH (go-jose/v3 CVE-2026-116587), 3 MEDIUM; PostgreSQL 2 MEDIUM. Reachability UNDETERMINED. Retain the known-good local images.

Cause: `go.step.sm/crypto v0.92.0` migrates to `go-jose/v4`; Caddy v2.11.9 still relies on `smallstep/certificates v0.30.2` which calls old JWT APIs. Updating just crypto fails Go compilation (`CompactSerialize`, `Audience`). **Do not replace the full crypto dependency with v4 in isolation or suppress the CVE.**

This phase adds an independent, fail-closed scanner that checks a future *separately tagged candidate image* (no auto-pull), its own Trivy results, Go build-info, required Caddy module inventory, source SHA, and docker image identity. It never modifies the known-good images, images in Phase32 Compose, PostgreSQL, or production data. A PASS only means candidate eligible for additional disposable runtime testing; **never production.** A known HIGH or CRITICAL or UNKNOWN finding blocks candidate qualification; MEDIUM findings require review. This gate does not prove exploit reachability or security of the Caddyfile.

## Run on Windows from the actual ProofLayer_Phase35 directory

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
python scripts/run-phase34-disposable.py --ack-disposable --ack-local-scan
```

When a legitimate, rebuilt **compatible** Caddy candidate exists locally with a recorded full 40-character source commit:

```powershell
python scripts/phase35_caddy_candidate_gate.py --ack-local-scan --candidate-image prooflayer-phase35-caddy-candidate:test --source-revision <40-hex-commit-sha>
```

Do not run the candidate command until a distinct candidate exists. `--candidate-image` performs no image pull or build; only inspects, scans and reads Caddy inventories. The offline mode is designed for preserved evidence, but does not prove an image was scanned in the current run. Output `milestones/phase35/local-reports/phase35-candidate-decision.json`. A passing report is insufficient to deploy; additionally complete Phase34 live Docker regression with the candidate, module comparison, certificate path semantics and authorized review.

For known-good image context only (does NOT fix vulnerability):
```powershell
docker run --rm --network none --entrypoint caddy prooflayer-phase32-caddy:test build-info | Select-String 'go-jose','smallstep','x/net'
trivy image --scanners vuln --severity HIGH,CRITICAL prooflayer-phase32-caddy:test
```

Operational restrictions: never run production migrations or `docker compose down -v`, do not override `gosu`/PostgreSQL entrypoint, never suppress Trivy findings. Draft billing migration remains review-only.
