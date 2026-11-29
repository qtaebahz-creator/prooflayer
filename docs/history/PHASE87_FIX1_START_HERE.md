# ProofLayer Phase 87 Fix 1 — Entrypoint Repair and Safe Existing-Lab Plan Update

## Scope and evidence

This release corrects `phase87/lab.py` so each of the three Docker Compose services explicitly runs `/usr/local/bin/etcd`, as required by the vetted pinned `gcr.io/etcd-development/etcd` image demonstrated in the operator's Windows transcript. It adds guarded support for a **previously generated and manually patched Phase 87 disposable lab**. This operation **does not call Docker, stop containers, restart services, change cluster data, or regenerate certificates**.

The original Phase 87 Docker lab has already been bootstrapped by the operator and shown three `started` voting members, one leader, three healthy endpoints, and a successful linearizable read. **Those live results refer to the operator's original Windows lab, not to any Docker execution by the package author**. The Fix1 archive itself has not been tested with a real Docker Engine here. No evidence of physically independent hosts, failure tolerance, external fencing, RTO, RPO, or production readiness exists.

## On Windows: run unit tests first

Extract the Fix1 ZIP as a new project directory (do not overwrite or delete the existing Phase87 working directory). From its root in PowerShell:

```powershell
$env:PYTHONPATH = '.'
python -m unittest discover -s tests -p 'test_phase87_fix1.py' -v
python -m unittest discover -s tests -p 'test_phase87_lab.py' -v
python scripts/run-phase87-lab.py validate
python scripts/run-phase87-lab.py rehearse --ack-disposable
```

## Repair the EXISTING working Windows lab without changing data or containers

The original lab was created inside your prior Phase87 project folder. Use the **actual absolute existing folder** in `$ExistingLab`; below is the path reported by the operator. Do **not** create a new lab over this folder, and do **not** run `start` on a populated cluster. The source of the repair script is in the extracted Fix1 project but the target is the old lab path.

```powershell
$ExistingLab = '%USERPROFILE%\Desktop\New folder113\ProofLayer_Phase87_Candidate_2026-11-14\ProofLayer_Phase87\phase87-disposable-lab'
python scripts/run-phase87-lab.py repair-existing --lab-dir $ExistingLab
```

The preview is read-only. It will accept only the original Phase87 generated Compose or the exact manually repaired Compose adding `entrypoint: ['/usr/local/bin/etcd']` to each service. It also validates the original safety manifest, CA and leaf certificates, private-key pairing, and prevents unrelated modifications. If preview is successful and this is your disposable lab, explicitly approve applying the repair:

```powershell
python scripts/run-phase87-lab.py repair-existing --lab-dir $ExistingLab --apply --ack-disposable
python scripts/run-phase87-lab.py verify --lab-dir $ExistingLab
```

The script makes `compose.phase87.pre-fix1.backup` and `manifest.pre-fix1.backup` copies before altering the Compose and manifest. It writes the exact expected new Compose and updates `compose_sha256` in the manifest, then verifies the result. TLS private keys, certificates, and **all `data/` content remain untouched**, and existing Docker containers remain running. The backups contain Compose and manifest only (no TLS private keys). If you already applied the repair, re-running is a no-op. The repair will refuse unexpected Compose changes or existing backup files pending manual review.

Finally, independently check running containers and the cluster baseline (no writes):

```powershell
$Compose = Join-Path $ExistingLab 'compose.phase87.json'
docker compose -p prooflayer-phase87-disposable -f $Compose ps -a
docker compose -p prooflayer-phase87-disposable -f $Compose exec -T etcd-a /usr/local/bin/etcdctl `
  --endpoints=https://etcd-a:2379,https://etcd-b:2379,https://etcd-c:2379 `
  --cacert=/tls/ca.crt --cert=/tls/observer.crt --key=/tls/observer.key `
  endpoint health -w table
```

Never use `docker compose down -v`, delete the lab directory, or run `prepare` on the existing folder. Do not run `start` on populated data; its safety check deliberately refuses a fresh bootstrap with non-empty directories.

## New disposable lab (optional; not necessary for your existing working cluster)

When creating a **fresh** lab with a new path, `prepare` now generates three Compose services with a valid entrypoint and a correct digest. `verify` and `start --ack-disposable` behave as in Phase 87; start requires empty cluster data folders and explicit approval. `observe --ack-disposable` still reads actual etcd endpoints and refuses inconsistent evidence.

## Error output

Docker Compose start or config failures now provide a bounded, sanitized stderr excerpt to help diagnose errors, instead of only showing `BLOCKED (ValueError)`. No private key bytes or KV data are intentionally logged. Review diagnostics before sharing them externally.

**Always:** HA NOT_PROVEN; RTO/RPO NOT_PROVEN; production BLOCKED; independent physical hosts NOT_PROVEN. This is a single-Docker-host lab only.
