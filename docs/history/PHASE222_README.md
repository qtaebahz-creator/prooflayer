# Phase 222 — rebuilt local integration test (2026-11-28)

`scripts/phase222_integration.py` replaces the lost `phase219_integration.py` (was only in the phase 219 zip).
It starts a real ProofLayer HTTP server on 127.0.0.1 (SQLite + Ed25519 keyring + trust anchor + C03 witness)
in a temporary directory and runs 56 checks:

- A. startup and /health (witness status, no detail leak)
- B. phase 220 admin token: F4 (state/events/dry-run) and F5 (authorize, no side effect)
- C. phase 220 secrets: F1/F2 (5 secret field names refused, nothing stored)
- D. full contract lifecycle over HTTP (approve, activate, allow/deny/require_approval, budget, evidence, signed receipt)
- E. ledger chain + witness consistency
- F. evidence bundle verified offline with the pinned trust anchor; tampered bundle fails
- G. C03 fail-closed: witness write failure -> 503, then recovery
- H. restart: state recovered, pinned minimum event count accepted
- I. tampering: F3 delete-last-event, old DB restore, forged receipt, removed receipt, deleted witness below pin

## Run
    set PYTHONPATH=src
    python scripts\phase222_integration.py --report phase222\integration_report_windows.json

Exit code 0 and `RESULT: PASS 56/56` means everything passed. `--keep` keeps the temp directory.

## Evidence
- `phase222/integration_report_linux.json`: Python 3.13 on Linux, 56/56 PASS.

## Finding F6 (found by this script on Windows) — fixed
`verify_evidence_bundle()` crashed with `zlib.error` (corrupted deflate data) and `NotImplementedError`
(corrupted ZIP header) instead of returning `result: FAIL`. The offline verifier must fail closed on any input.
- Fix: `src/prooflayer/offline_verifier.py` catches these on open and read (`phase222/phase222_offline_verifier.patch`,
  original in `phase222/original_src/`).
- Regression test: `tests/test_phase222_offline_verifier_corruption.py` flips **every byte** of a real bundle
  (and truncates it) and requires a report, never an exception. It reproduces the crash on the old verifier.
- Full suite after fix: 2577 passed, 12 failed (same phase34 Trivy-report failures) — `phase222/pytest_after_222.log`.
- Verified by user on Windows (Windows-10-10.0.19045-SP0 Python 3.14.10): 56/56 PASS (2026-11-28) — phase222/integration_report_windows.json
