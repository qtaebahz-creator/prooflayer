# Phase 225 — pre-publication audit and clean public copy (2026-11-29)

The working folder is NOT changed (except this note and `scripts/export_public_copy.py`).
A separate, publishable copy is generated next to it: `..\ProofLayer_public`.

## Audit of the working folder (read-only)
- No private key files, `.env`, databases or real tokens (GitHub/AWS/OpenAI/Slack/Google patterns).
- The 4 files containing "BEGIN PRIVATE KEY" are detectors/tests that reject keys.
- No real public IPs (only 8.8.8.8); emails are example.* or Alpine maintainers inside Trivy reports.
- The folder is not a git repository → the public repo starts with a fresh history.
- Found: owner's full name + Windows profile paths in 18 `PHASE8x–10x_START_HERE.md` files (43 occurrences).
- Found: 154 files and 95 `phaseNN/` folders at the root; an empty stray file named `python`;
  `src/*.egg-info`; per-run `local-reports/` output in 19 milestone folders; no vulnerability-reporting
  section in SECURITY.md.

## Export (`scripts/export_public_copy.py`)
    python scripts/export_public_copy.py <working> ..\ProofLayer_public --milestones ^
        --redact-path "C:\Users\<you>" --forbid <name> --forbid <github-user>
- Root: 154 files + 106 folders → **28 entries**. Milestone notes → `docs/history/`, `phaseNN/` + `REPORTS/` → `milestones/`.
- Paths in tests/scripts/Dockerfiles/compose/.gitignore rewritten; 4 hand-reviewed test edits (script stops if
  they no longer apply); 13 milestone checksum manifests re-hashed for the new layout (listed in EXPORT_MANIFEST.json).
- Profile path → `%USERPROFILE%` (43). Excluded: .venv, caches, dist, egg-info, every `local-reports/`, stray `python`.
- SECURITY.md gains "Reporting a vulnerability" (GitHub private reporting). `.gitignore` ignores `local-reports/`.
- The export refuses to finish if a private key, token or any `--forbid` word remains (mutation-tested).

## Evidence
- Full test suite on the export (Python 3.13): **2588 passed, 12 failed** — the 12 are phase34 tests that need
  host-generated Trivy reports (intentionally not published). Working folder: 2599 passed, 1 honest phase34 failure.
  2588 + 11 = 2599 → nothing broken by the restructuring. (Subtest totals vary run-to-run because the
  phase222 corruption test creates one subtest per bundle byte.)
- The copy generated on this PC (Python 3.10) is byte-identical to the tested copy: 899/899 files, same SHA-256.

## Not done yet
- Demo video.

## Follow-ups done (2026-11-29)
- New README for newcomers (old one kept as `docs/reference.md`).
- `tests/test_phase34_evidence_gate.py` skips with an explanation when the Phase 33 Trivy evidence is absent
  (class-level `skipUnless`, test bodies unchanged). With evidence (this PC): 12 run, the 1 honest failure remains.
  Fresh public copy: **2588 passed, 12 skipped, 0 failed**.
