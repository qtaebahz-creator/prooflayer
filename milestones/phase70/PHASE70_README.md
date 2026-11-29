# ProofLayer — Phase 70: Trusted Key Lifecycle & Shared-Local Replay Protection

**Status:** Offline laboratory candidate; **NOT** multi-host, real fencing, or production-ready.

## Purpose

Extends Phase 69 (signed simulated fencing evidence) with an explicit key-lifecycle registry and a durable SQLite replay registry shared between *independent local Python processes*:

- Immutable key IDs; enroll a trusted simulated controller's Ed25519 public key with validity window.
- Rotate: atomically retire the previous key and activate a newly registered key; retired keys fail closed immediately.
- Revoke: atomically mark active key revoked; never accept future evidence from it.
- Check key status and time at **verification**, not only at signature issuance.
- Enforce unique `nonce` and `request_id` in the SQLite transaction that consumes the evidence; concurrent processes compete for one insertion.
- Reject missing/unopenable ledger, symlink files, invalid signatures, wrong target, epoch and request IDs, and unavailable or expired trust entries.
- Append local SHA-256 hash-linked audit rows to record enroll/rotation/revocation/consumption. This is tamper-*evident* relative to a trusted external hash anchor, **not** tamper-proof if an attacker controls the database.

**Limit:** This is NOT a distributed replay service. SQLite on a single local filesystem is neither linearizable replication across independent hosts nor suitable for multi-host fencing consensus. Do not put the SQLite file on a network filesystem and claim distributed safety. A future stage requires a vetted consensus-backed store, authenticated controller/identity enrollment, quorum-loss validation, and independent fencing evidence.

## Windows PowerShell

From inside `ProofLayer_Phase70`:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p "test_phase70_lifecycle.py" -v
python scripts/run-phase70-lifecycle.py validate
Get-Content "milestones/phase70/local-reports/phase70-decision.json" -Raw
```

Expected: `39 tests ... OK` (symlink test may skip on Windows); `PHASE70_KEY_LIFECYCLE: PASS`, `PHASE70_SHARED_LOCAL_REPLAY_GATE: PASS`, `PHASE70_DISTRIBUTED_CONSENSUS: NOT_EXECUTED`, `PHASE70_LIVE_FENCING: NOT_EXECUTED`, `PHASE70_MULTI_HOST_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED`.

### Security properties and limits

1. Phase 69 checks signature, signed identity bindings, freshness and simulation-only audience; Phase 70 checks the persistent key's *current* status and validity in the same serialized SQLite transaction as nonce consumption.
2. Rotation intentionally invalidates outstanding proofs from retired keys, favoring fail-closed safety over graceful continuity. No private keys are stored in repository or registry. Temporary keys are generated in memory for the demonstration.
3. Audit hashes require externally anchored integrity to prevent rewriting the entire log and hashes; none exists here.
4. SQLite durability depends on the local filesystem, host failure domain and backup; it is not externally replicated in this phase.
5. Test labels `SIMULATED_*` and `VERIFIED_AND_CONSUMED_SIMULATION_ONLY` never authorize real promotion or fencing; code performs no network, Docker or OS fencing operations.
6. Host symlink capabilities vary. Re-run the symlink safety test in a suitable Linux environment; a skipped host test does not constitute a pass.

### Phase 71 suggestion

Consensus-backed Replay Registry Specification & Fault-Injection Harness: specify linearizable conditional consumption and key revocation, simulate quorum loss/timeouts, and ensure deny-by-default under ambiguous commits. Actual distributed service integration remains a separate, explicitly authorized deployment phase.
