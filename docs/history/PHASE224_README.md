# Phase 224 — VPS deployment package (Ubuntu 24.04) — 2026-11-29

Replaces the lost Phase 218 package. Everything is in `deploy/vps/` — start with `deploy/vps/README.md` (Arabic).

- `harden.sh` (updates, unattended upgrades, SSH keys only with lock-out guard, ufw 22/80/443, fail2ban)
- `install.sh` (system user, read-only release, venv, receipt + separate witness keys, random secrets, sandboxed systemd unit, daily backup timer; idempotent)
- `https-caddy.sh` (official Caddy, Let's Encrypt, only 8080 public, admin token filtered out of access logs)
- `verify.sh` (31 checks: permissions, loopback-only ports, firewall, SSH, health + C03 witness, auth, backup, HTTPS, phase 222 integration) → `/var/lib/prooflayer/verify-report.json`
- `container-test.sh` (free rehearsal in an `ubuntu:24.04` Docker container)

## Evidence (cloud rehearsal, Ubuntu 24.04, offline, test mode)
- `install.sh` ran twice; keys and secrets unchanged on the second run (idempotent).
- `verify.sh`: **PASS 17 / FAIL 0 / SKIP 10** (systemd/ufw/ssh/ss/HTTPS skipped in a container).
- Mutation checks: key file 0644, env file 0644 and witness dir 0777 are each reported as FAIL.
  (This also found and fixed a bug: an `exit 1` inside a check ended the whole script.)
- `systemd-analyze verify`: all units clean; `systemd-analyze security`: prooflayer.service exposure **3.0 OK**.
- **User's Docker Desktop (ubuntu:24.04 container, online, 2026-11-29): PASS 20 / FAIL 0 / SKIP 7.**
  Real `apt` hardening packages and `pip install cryptography==50.0.2` from PyPI; port checks V12–V14
  (loopback-only 8080–8082, no unexpected public ports) ran and passed; install.sh idempotent.
  Release: `dist/prooflayer-release-0.7.0.tar.gz` sha256 `535c2ab80975fa9dd1e26a204f7c66b48ae0ca19e80e6972ca537c6656162f15`.
- Not yet run: on a real VPS (systemd, ufw, sshd, fail2ban, backup timer, HTTPS checks).
