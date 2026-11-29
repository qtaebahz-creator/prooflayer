# Phase 220 — API hardening (F1/F2/F4/F5) — applied 2026-11-28

Applied to this Windows copy (Candidate 2026-11-17). Rebuilt from the phase 219/220
handoff because the original ProofLayer_Phase219_220.zip was not available here.

## Changes
- `src/prooflayer/gateway.py`
  - F1: `register_contract()` and `register_subcontract()` now call `_assert_no_embedded_secrets()`
    (previously only the wizard preview did).
  - F2: `_SECRET_FIELD_MARKERS` extended: passwd, passphrase, apikey/api_key, accesskey/access_key,
    credential, bearer, cookie, connectionstring.
- `src/prooflayer/api.py`
  - F4: every `GET /v1/*` (state, events, recovery dry-run, authorization validate) needs
    `X-ProofLayer-Admin-Token` when an admin token is configured. `/health` and `/ui/*` unchanged.
  - F5: `POST /v1/contracts/{id}/actions/authorize` (and any `/v1/*` POST) now needs the admin token.
- `tests/test_phase220_api_hardening.py`: 7 tests.

## Evidence
- `phase220/pytest_before_220.log`: 2551 passed, 12 failed.
- `phase220/pytest_after_220.log`: 2558 passed, 12 failed (same 12, all in
  `test_phase34_evidence_gate` — missing phase33/local-reports Trivy files, not a code fault).
- Run on Python 3.13 (project needs >= 3.11 for `enum.StrEnum`).
- `phase220/original_src/` = pre-patch files; `phase220/phase220_api_hardening.patch`; `phase220/SHA256SUMS.txt`.

## Verify on Windows
    set PYTHONPATH=src
    python -m unittest tests.test_phase220_api_hardening -v

## Status (unchanged)
- F3 (deleting the last SQLite event is not detected locally) stays OPEN -> needs control C03 (external witness/anchor).
- pilot_ready = NOT_PROVEN; production_readiness = BLOCKED; C01–C12 UNASSIGNED / NOT_VERIFIED.
- Breaking note: API clients that read `/v1/*` or call authorize without the admin header now get 401.
- Verified by user on Windows, Python 3.14.10: 7/7 OK (2026-11-28).
