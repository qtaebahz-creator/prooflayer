# ProofLayer Phase 18 — Windows test compatibility fix

This patch changes **only two test files**, not application code, database migrations, or deployment settings.

- `tests/test_github_auth.py`: create the test-only RSA private key in a temporary directory and close the file before the GitHub JWT provider reads it. This avoids Windows `NamedTemporaryFile` share-mode errors without relaxing signing checks.
- `tests/test_rebuild_phase15_fixture.py`: skip only the symlink-specific test on Windows when the operating system raises WinError 1314 (insufficient symlink privilege); other errors still fail normally, and the test continues to run on platforms where symlink creation works.

The project remains Phase 18, not Phase 19. The Windows symlink security check will be **skipped**, not passed, until Windows allows symlink creation. HTTPS, browser, and PostgreSQL tests are not covered by this unit-test result.

Validation in independent Linux test workspace: `PYTHONPATH=src python -m unittest discover -s tests -q` → 248 tests, OK.

To run on Windows, open PowerShell in this project's `ProofLayer_Phase18` folder and execute:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -q
```

Expected: `Ran 248 tests`, `OK (skipped=3)` if the two previous skips still apply and symlink creation is still blocked. The skip count may differ depending on optional dependencies and local privileges.
