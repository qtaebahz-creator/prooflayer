# Phase 70 — Start Here

This bundle **retains Phase 1–69 sources** and adds `phase70/key_lifecycle.py`, `scripts/run-phase70-lifecycle.py`, `scripts/phase70-consume-worker.py`, `tests/test_phase70_lifecycle.py`, and `phase70/PHASE70_README.md`.

Run the PowerShell commands in `phase70/PHASE70_README.md`. Phase 70 uses the cryptography dependency from Phase 69. The CLI writes `phase70/local-reports/phase70-decision.json` without connecting to any live host.

Deployment safety: `HA: NOT_PROVEN`, `RPO: NOT_PROVEN`, `PRODUCTION: BLOCKED`.
