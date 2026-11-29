# Phase 221 — Control C03: external witness against ledger rollback (2026-11-28)

Closes finding **F3** (deleting the newest SQLite event was not detected) — locally.

## Idea
After every ledger append, an Ed25519-signed receipt `{eventCount, rootHash, ...}` is appended to
`witness.jsonl` in a directory **outside** the database directory. Receipts are hash-linked.
At startup (and while degraded) the database is checked against the newest receipt:

| Tampering | Result |
|---|---|
| delete last event(s) / restore older DB copy | `ledger_rollback` → startup stopped |
| rewrite history and recompute the whole chain | `witness_root_mismatch` |
| forged / edited receipt | `receipt_signature_invalid` |
| receipt removed from the middle | `receipt_sequence_gap` |
| witness log deleted/rolled back below pinned minimum | `witness_rollback` |
| DB ahead of witness (crash between writes) | accepted, catch-up receipt written |

Fail-closed: if a receipt cannot be written, the witness is **degraded**: `POST` requests get
`503 witness_unavailable`, `/health` returns 503 `degraded`, until the DB re-verifies against the last good
receipt and a fresh receipt is written. A degraded witness never "blesses" a rollback.

## Files
- new `src/prooflayer/witness.py`
- `api.py` (/health witness status, 503 on mutations while degraded), `control_center.py` (C03 card),
  `pilot.py` (opt-in startup check), `cli.py` (`witness-init`)
- `tests/test_phase221_witness.py` — 17 tests (incl. exact F3 scenario)
- `phase221/` — original_src, patch, pytest log, SHA256SUMS

## Evidence
- Full suite: **2575 passed, 12 failed** (same 12 phase34 Trivy-report failures as before; 2558 + 17 new).
- Mutation check: disabling the rollback comparison makes the 3 rollback tests fail (tests are real).

## Enable (opt-in)
    python -m prooflayer witness-init --private-key C:\secure\witness.pem --public-key C:\secure\witness.pub.json
    set PROOFLAYER_WITNESS_DIR=D:\prooflayer-witness
    set PROOFLAYER_WITNESS_PRIVATE_KEY_PATH=C:\secure\witness.pem
    set PROOFLAYER_WITNESS_PUBLIC_KEY_PATH=C:\secure\witness.pub.json
    set PROOFLAYER_WITNESS_MIN_EVENTS=0
Requires `--database`. The witness directory must not be inside the database directory.

## Verify
    set PYTHONPATH=src
    python -m unittest tests.test_phase221_witness -v

## Status
- C03 = **IMPLEMENTED_LOCAL**, not VERIFIED. A same-machine witness does not stop an attacker who controls
  the whole machine (they can roll back witness.jsonl too). Full C03 needs the witness on another disk/host
  (`WitnessStore` is the extension point for a remote store) plus an operator-pinned `PROOFLAYER_WITNESS_MIN_EVENTS`.
- pilot_ready = NOT_PROVEN; production_readiness = BLOCKED.
- Verified by user on Windows, Python 3.14.10: 17/17 OK (2026-11-28).
