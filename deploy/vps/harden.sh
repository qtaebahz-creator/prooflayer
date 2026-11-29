#!/usr/bin/env bash
# Step 1 — harden a fresh Ubuntu 24.04 VPS. Safe to re-run.
#   sudo bash deploy/vps/harden.sh
source "$(dirname "$0")/common.sh"
require_root
require_ubuntu_2404

log "System updates and base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get -y -q full-upgrade
apt-get -y -q install --no-install-recommends \
  python3 python3-venv python3-pip sqlite3 curl ca-certificates iproute2 \
  ufw fail2ban unattended-upgrades gnupg debian-keyring debian-archive-keyring apt-transport-https
ok "packages installed"

log "Automatic security updates"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
CONF
ok "unattended-upgrades enabled"

if is_test; then
  warn "TEST MODE: skipping SSH, firewall and fail2ban changes"
  exit 0
fi

log "SSH: keys only (refuses to lock you out)"
key_found=0
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -s "$f" ] && grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2|sk-)' "$f" && key_found=1
done
if [ "$key_found" -ne 1 ]; then
  die "no SSH public key found in authorized_keys; add your key first, password login was NOT disabled"
fi
cat > /etc/ssh/sshd_config.d/60-prooflayer.conf <<'CONF'
# ProofLayer hardening (deploy/vps/harden.sh)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
CONF
sshd -t || { rm -f /etc/ssh/sshd_config.d/60-prooflayer.conf; die "sshd config test failed; change reverted"; }
systemctl reload ssh 2>/dev/null || systemctl restart ssh
ok "password login disabled (keep this session open and test a NEW ssh login before closing it)"

log "Firewall: allow only SSH (22), HTTP (80), HTTPS (443)"
ufw --force reset >/dev/null
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable
ok "ufw active; ports 8080-8082 stay closed"

log "fail2ban for SSH"
cat > /etc/fail2ban/jail.d/prooflayer-sshd.local <<'CONF'
[sshd]
enabled = true
backend = systemd
maxretry = 5
bantime = 1h
CONF
systemctl enable --now fail2ban >/dev/null
systemctl restart fail2ban
ok "fail2ban active"

log "Hardening complete. Next: sudo bash deploy/vps/install.sh"
