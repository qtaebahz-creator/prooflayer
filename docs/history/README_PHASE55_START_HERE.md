# Phase 55 Fix 1 — Trivy-gated local etcd/Raft lab

Based on the user-tested `prooflayer-etcd:patched-v2` image, etcd v3.6.16 built with go1.26.11. User-provided Trivy report for image v2: 0 HIGH/CRITICAL/UNKNOWN for etcd, etcdctl, etcdutl; single-node etcd starts and elects a leader. **No three-node result verified yet.**

This Fix1 updates Phase55 runner and image allowlist, fixes an entrypoint conflict (`scratch` already sets ENTRYPOINT to etcd), switches Docker named volume mount to `/var/lib/etcd` (the populated nonroot writable path), requires a Trivy pass for the three-node experiment, and retains fail-closed lifecycle and no published ports. Dockerfiles are included for reproducible rebuild; build is not run by this package. No container scanning or Docker integration was performed by package author in this environment. The original v2 image is on the user's Windows Docker Desktop, not bundled into ZIP.

## Execute in Windows PowerShell (project root)

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -p 'test_phase55_dcs.py' -v
docker image inspect prooflayer-etcd:patched-v2 --format '{{.Id}}'
trivy image --scanners vuln --severity HIGH,CRITICAL,UNKNOWN --format table prooflayer-etcd:patched-v2
python scripts/run-phase55-dcs.py rehearse `
  --ack-disposable `
  --ack-image-pull `
  --ack-quorum-test `
  --ack-kill-lab-voters `
  --scan-image
Get-Content 'phase55/local-reports/phase55-decision.json' -Raw
```

If building from scratch: `docker build -f Dockerfile.etcd-patched-v1 -t prooflayer-etcd:patched-v1 .` then `docker build -f Dockerfile.etcd-scratch -t prooflayer-etcd:patched-v2 .`, then rescan. Tag is local and cannot be pulled automatically. Avoid manually removing named Docker volumes during test. Three etcd nodes occupy the **same host** and communicate over an unencrypted internal Docker network; this is only a disposable experiment. The 3-member cluster uses `--data-dir=/var/lib/etcd` with a distinct Docker named volume per node.

## Limitations

- Zero findings in a particular Trivy run is not proof of zero latent vulnerabilities.
- Need to inspect logs and exit status for the multi-node experiment.
- No real Patroni-managed PostgreSQL, cross-host DCS, external fencing, or production mTLS.
- `PHASE55_HA: NOT_PROVEN` and `PRODUCTION: BLOCKED` until those are implemented and independently verified.

## Fix 3 (2026-11-12)
The Windows Fix2 rehearsal passed Trivy and 3-member etcd health but failed the first CAS transaction with `Error: EOF`. `phase55/dcs.py` now terminates the otherwise empty ELSE section of the `etcdctl txn` script with a third newline (`\n\n\n` after the success `put`). See `README_PHASE55_FIX3.md`. Full Docker end-to-end test still pending; no production-readiness claim.
