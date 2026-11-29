# ProofLayer Phase 69 — Authenticated Fencing Evidence & Replay-Resistant Verification

**Strict scope: offline mock evidence only.** The in-memory Ed25519 private key is generated per run and never serialized. The SQLite replay ledger is an isolated local test fixture. The test demonstrates verification of cryptographic signatures using an explicitly trusted public key, domain separation, request/target/leadership-epoch binding, evidence validity times and durable uniqueness of `nonce` and `request_id`. This is **not** proof of actual physical fencing or identity attestation.

## Installation dependency

Python requires `cryptography` (Ed25519). In a trusted Windows virtual environment, install with `python -m pip install cryptography`. Avoid pulling packages in a restricted environment without reviewing package provenance. No passwords, private keys, or provider access tokens are included in this release.

## PowerShell

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase69_evidence.py' -v
python scripts/run-phase69-evidence.py validate
Get-Content milestones/phase69/local-reports/phase69-decision.json -Raw
```

Expected: `PHASE69_SIGNED_EVIDENCE: PASS`, `PHASE69_REPLAY_RESISTANCE: PASS`, `PHASE69_LIVE_FENCING: NOT_EXECUTED`, `PHASE69_MULTI_HOST_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

## Safety/limitations

- Ed25519 authenticates to a test trust record, not to an actual external power controller. Test trust records are generated locally.
- A forged claim signed by an attacker-controlled key is rejected if that public key is not in the trusted registry; independent attestation of trusted key ownership remains absent.
- `VERIFIED_AND_CONSUMED_SIMULATION_ONLY` is never an authorization to promote a database, terminate a host, or fence a cloud instance.
- The ledger uses transaction locking and unique constraints; persistent replay resistance applies only to this single SQLite ledger. A distributed control plane needs a replicated durable replay store and independent fencing evidence.
- Real Multi-Host HA, mTLS handshake, independent fencing, and RPO remain unproven. **Production: BLOCKED.**
