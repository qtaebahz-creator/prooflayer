# Phase 55 Fix 3 — Correct etcdctl txn EOF handling

## Verified cause
Phase55 Fix2 passed 14 Python tests, the Trivy gate, and the 3-member etcd health check on the user's Windows Docker Desktop, but the first `etcdctl txn` failed with `Error: EOF` even with `docker exec -i`.

`etcdctl txn` parses **three sections** (comparisons, success requests, failure requests); a blank line terminates **each** section. The old `transaction_input` ended with `\n\n` after the `put`: this terminated the THEN section but did **not** terminate the empty ELSE section. Fix3 ends the input with `\n\n\n`, explicitly terminating the empty ELSE section. The CAS remains atomic and never performs an unconditional `put`.

Source: https://github.com/etcd-io/etcd/blob/main/etcdctl/README.md#txn-options

## Windows PowerShell
From the `ProofLayer_Phase55` project root (the patched `prooflayer-etcd:patched-v2` image remains on the same Docker Desktop):

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase55_dcs.py' -v
python scripts/run-phase55-dcs.py rehearse `
  --ack-disposable `
  --ack-image-pull `
  --ack-quorum-test `
  --ack-kill-lab-voters `
  --scan-image
Get-Content 'phase55/local-reports/phase55-decision.json' -Raw
```

**Expected**: 16 Phase55 unit tests pass. **Unverified**: a full successful 3-node rehearsal. The Docker rehearsal must be run on Windows and reviewed. If the next failure occurs at another phase, preserve its output and JSON report.

The test is disposable, uses three containers on ONE Docker host, uses internal unencrypted HTTP, and deliberately kills two lab voters. It does not promote PostgreSQL or implement Patroni, cross-host HA, fencing, or production TLS. `PHASE55_HA: NOT_PROVEN`, `PRODUCTION: BLOCKED` remain mandatory.
