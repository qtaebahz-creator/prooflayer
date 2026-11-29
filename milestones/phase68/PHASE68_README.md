# Phase 68 — Secure Multi-Host Offline Preflight & Fencing Adapter Simulation

**Scope:** A non-networking offline safety-policy preflight and an IN-MEMORY mock fence decision gate. It never reads local certificate private keys, resolves DNS, connects to hosts, executes `docker`, calls any cloud API or fences any device. A simulated confirmation MUST NOT be used for real write promotion.

## New components
- `milestones/phase68/preflight.py`: address/reference policy checks, strict fail-closed simulated fencing evidence gate, deterministic audit integrity digests (SHA-256; *not signed provider attestations*).
- `scripts/run-phase68-preflight.py`: offline CLI with separate configuration/simulation and readiness statuses.
- `tests/test_phase68_preflight.py`: positive and negative cases including stale confirmation, mismatched target/request, timeouts and unsafe TLS references.
- `milestones/phase68/local-reports/phase68-decision.json`: local policy decision produced by CLI.

## Windows PowerShell
```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase68_preflight.py' -v
python scripts/run-phase68-preflight.py validate
Get-Content 'milestones/phase68/local-reports/phase68-decision.json' -Raw
```

Expected: `PHASE68_CONFIGURATION_POLICY: PASS`, `PHASE68_FENCING_SIMULATOR: PASS`, `PHASE68_LIVE_PREFLIGHT: BLOCKED`, `PHASE68_MULTI_HOST_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

**Safety boundary:** A mock `SIMULATED_CONFIRMATION_ONLY` proves solely that a programmatic decision gate accepts a well-formed mock assertion. It provides no evidence that any host is off, isolated, or incapable of writing. Do not connect it to a real Patroni promotion path. Even a local certificate-reference format check is *not* a TLS handshake. A future authorized integration must verify controller identities, cryptographic signatures, request/instance binding, freshness, controller independence, actual power/instance state, replay resistance and continuous writability.
