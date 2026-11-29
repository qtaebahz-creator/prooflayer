# ProofLayer Phase 33 — security decision and reproducibility evidence

**Development/test milestone; production explicitly BLOCKED.** Phase32 completed the
365-test suite (3 skipped) and an isolated HTTPS/auth/tenant/RLS/backup/restore
rehearsal on the owner's Docker Desktop. Phase33 adds a fail-closed local image
identity and fresh vulnerability evidence gate, not a vulnerability bypass.

## Current risk register

| Asset | Finding | Status | Risk decision |
|---|---|---|---|
| Backend | No findings in Phase31/32 Trivy checks | Re-scan mandatory | Do not assert zero indefinitely |
| Caddy custom v2.11.9 | go-jose/v3 v3.0.5, CVE-2026-116587 HIGH (crafted JWK RSA parameters, DoS) | OPEN | Block production; isolated disposable integration only |
| Caddy custom v2.11.9 | x/net CVE-2026-78661 | No longer seen after upgrading x/net >=v0.62.0 | Re-scan and retest |
| PostgreSQL custom 16 | gosu rebuilt from 1.19 tag with Go 1.26.10 | HIGH/CRITICAL not found in test | Re-scan; not proof that PostgreSQL itself is free of all findings |

### Caddy residual risk applicability

Direct dependency traversal confirms `go.step.sm/crypto/jose` imports
`go-jose/v3`; its packages are in Caddy's compiled dependency tree. This is
**not** proof that attacker-provided JWK objects reach the vulnerable RSA parser
through the specific ProofLayer Caddyfile. Verify routes, certificate management,
admin API exposure, JWK validation and reachable code before any exception.
Smallstep crypto v0.92.0 uses go-jose/v4, but attempting the upgrade with
`smallstep/certificates v0.30.2` failed to compile due to JWT API mismatches.
Do not conceal the CVE, edit Trivy DB or assume it is remediated.

### Deterministic local test evidence (not registry digest approval)

The test images were built locally on Windows and verified by exact Docker
image IDs (shown below). Docker image IDs are **not** interchangeable with
registry manifest digest pins, and this is not a supply-chain attestation.

- `prooflayer-phase32-caddy:test`: `sha256:1341817bfdfb7b5f307b0fd90e9eac569279a0337a2dd10acb0c5353339da783`
- `prooflayer-phase32-postgres:test`: `sha256:9ad08c4276e641ac9bf73b70efdbe83793fc046657ac6ee87266ed0959f76202`

Local test base images previously observed: Caddy `caddy:2-alpine`
`sha256:78bd35025c7ba85961dd149ae670315129954e77abe2383ac47c89106b35ade9`,
PostgreSQL `postgres:16-alpine`
`sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139`,
Go `golang:1.26-alpine`
`sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696`.
These observed values are not a verified multi-platform release lock.

## Run on Windows PowerShell from project root

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -q
python scripts/run-phase33-disposable.py --ack-disposable --ack-local-scan
```

The combined script reruns the exact Phase32 isolated HTTPS/auth/RLS/postgres
backup/restore/outage exercise first. Then it checks image identity and produces
new Trivy JSON files at `milestones/phase33/local-reports/` (backend, proxy, postgres) and
`phase33-decision.json`. To run *only* the read-only local image scan:

```powershell
python scripts/phase33_security_gate.py --ack-local-scan
```

Expected with previously observed images: the **disposable rehearsal** may
PASS if scans confirm backend zero, PostgreSQL zero HIGH/CRITICAL and only the
known Caddy CVE remains HIGH. All other scanner failures or unexpected severe
findings block staging. This is NOT an authorization for network-exposed staging;
loopback-only isolated local test is the scope. The production gate is ALWAYS
BLOCKED: unresolved Caddy HIGH and unapproved supply-chain/persistence/secrets
controls. Do not upload reports containing environment metadata publicly.

## Future release gates before production

1. Find an upstream compatible Smallstep/Caddy release fixing go-jose/v3, or
   formally assess reachable code and obtain documented security exception
   with scope, controls, expiry and approver; no exception is implemented here.
2. Pin and attest source commits, Go module checksums and platform-specific
   registry image digests; record SBOM and build provenance.
3. Run high/critical plus all-severity re-scans of every actual final image,
   and review medium/low and unscanned assets separately.
4. Evaluate real staging secret storage, rotation, egress, TLS trust, rate limits,
   administrative endpoint exposure and access controls.
5. Repeat DB restore and rollback against a **designated non-production durable**
   database with explicit approval; current tmpfs exercises do not qualify.
6. Approve operational runbook, monitoring/alerts, incident response and
   deployment rollback. Billing draft `drafts/REVIEW_ONLY_0003_billing_lifecycle.sql`
   remains unapproved and must not be applied automatically.

Never run `docker compose down -v` or alter existing databases for these tests.
