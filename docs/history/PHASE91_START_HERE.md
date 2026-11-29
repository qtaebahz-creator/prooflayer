# ProofLayer Phase 91 — Persistent KV Integrity & Recovery Evidence Hardening

## Scope and proof boundary

This release is **read-only with respect to Docker and etcd**. It checks that the **existing retained Phase90 disposable key** is still present and matches its recorded SHA-256 on all three live nodes, in two separately operator-triggered capture sessions. It generates SHA-256-sealed JSON evidence and checks the link between the two captures. It does **not** write/delete keys, restart containers, change membership, rotate certificates, or run a failure injection.

SHA-256 chaining detects accidental/local mutation *without recomputing hashes*. It does **not** attest independent physical hosts, prove independent event timing, or establish a trusted external evidence anchor, digital signatures, or tamper resistance against an adversary able to rewrite every file. `HA`, `RTO`, `RPO` remain `NOT_PROVEN`; production stays `BLOCKED`.

## Prerequisites

Use PowerShell within `ProofLayer_Phase91`; Python 3 with dependencies installed, Docker Desktop with the **already running** Phase87 lab (3 healthy etcd containers), the Phase87 Fix1-corrected original lab plan, and the **successful actual Phase90** JSON report (`phase90-live-report.json` from the user's Phase90 folder).

Phase90 source should remain immutable and accessible. Do **not** use `phase90/local-reports/phase90-decision.json` for captures: it contains offline validations, not actual retained-key evidence.

## Safe offline checks (NO Docker invoked)

```powershell
$env:PYTHONPATH = "."
python -m unittest discover -s tests -p "test_phase91_evidence.py" -v
python scripts/run-phase91-evidence.py validate
python scripts/run-phase91-evidence.py rehearse --ack-disposable
Get-Content "phase91/local-reports/phase91-decision.json" -Raw
```

## On the existing disposable cluster (opt-in, ONLY read-only requests)

Copy/update these exact paths for your machine:

```powershell
$ExistingLab = "%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab"
$Phase90Report = "%USERPROFILE%\Desktop\New folder117\ProofLayer_Phase90_Candidate_2026-11-14\ProofLayer_Phase90\phase90-live-report.json"
$Baseline = Join-Path (Get-Location) "phase91-baseline-evidence.json"
$Followup = Join-Path (Get-Location) "phase91-followup-evidence.json"

python scripts/run-phase87-lab.py verify --lab-dir $ExistingLab
python scripts/run-phase91-evidence.py capture --lab-dir $ExistingLab --phase90-report $Phase90Report --output $Baseline --ack-disposable --ack-readonly-live
python scripts/run-phase91-evidence.py verify-offline --baseline $Baseline
```

Later, in a **separate PowerShell session** with the same environment and paths, re-run the two capture path variable assignments and:

```powershell
python scripts/run-phase91-evidence.py recheck --lab-dir $ExistingLab --phase90-report $Phase90Report --baseline $Baseline --output $Followup --ack-disposable --ack-readonly-live
python scripts/run-phase91-evidence.py verify-offline --baseline $Baseline --followup $Followup
```

Do not overwrite either report. Do not share the contents of the lab's TLS private keys. Evidence JSON contains the test key name, but **not its test value**, and is safe to inspect after review for other identifying metadata. Keep immutable copies of the Phase90 report, the baseline, the follow-up and their original hashes in a separate trusted storage system if independent provenance is required; local SHA-256 alone is not a signature.

## What is intentionally out of scope

* Three independent physical hosts/fault domains — NOT_PROVEN
* Real host/storage destruction and restore — NOT_EXECUTED
* External write-once evidence anchor or trusted signing key — NOT_PROVEN
* PostgreSQL automatic failover, external fencing, HA/RTO/RPO — NOT_PROVEN
* Production — BLOCKED

Suggested Phase92: disposable *backup and restore* trial in a separate sandbox with explicit operator approvals, never replace or reset the currently working etcd cluster.
