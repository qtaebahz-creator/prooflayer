#!/usr/bin/env bash
# Step 2 — install or upgrade ProofLayer as a hardened systemd service. Safe to re-run:
# existing keys, secrets, database and witness log are never overwritten.
#   sudo bash deploy/vps/install.sh
source "$(dirname "$0")/common.sh"
require_root
require_ubuntu_2404

PY=/usr/bin/python3
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python >= 3.11 required"
VERSION=$("$PY" -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["project"]["version"])' "$PL_RELEASE_ROOT/pyproject.toml")
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

log "Service account"
if ! id "$PL_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$PL_STATE" --no-create-home --shell /usr/sbin/nologin "$PL_USER"
  ok "created system user $PL_USER (no login shell)"
else
  ok "user $PL_USER exists"
fi

log "Directories and permissions"
install -d -m 0755 -o root -g root "$PL_OPT" "$PL_OPT/releases"
install -d -m 0750 -o root -g "$PL_USER" "$PL_ETC"
install -d -m 0700 -o "$PL_USER" -g "$PL_USER" "$PL_KEYS" "$PL_STATE" "$PL_DATA" "$PL_BACKUPS" "$PL_WITNESS"
ok "state $PL_STATE, witness $PL_WITNESS (separate tree), keys $PL_KEYS"

log "Release $VERSION"
RELEASE="$PL_OPT/releases/$VERSION-$STAMP"
install -d -m 0755 "$RELEASE"
for item in src pyproject.toml README.md LICENSE examples scripts deploy; do
  [ -e "$PL_RELEASE_ROOT/$item" ] && cp -a "$PL_RELEASE_ROOT/$item" "$RELEASE/"
done
find "$RELEASE" -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root "$RELEASE"
chmod -R u=rwX,go=rX "$RELEASE"
ln -sfn "$RELEASE" "$PL_APP"
ok "release at $RELEASE (read-only for the service)"

log "Python virtual environment"
umask 022
if [ "${PROOFLAYER_DEPLOY_OFFLINE:-0}" = "1" ]; then
  [ -x "$PL_VENV/bin/python" ] || "$PY" -m venv --system-site-packages "$PL_VENV"
  "$PL_VENV/bin/pip" install -q --no-deps --no-build-isolation --no-index --force-reinstall "$RELEASE"
  warn "OFFLINE rehearsal: used system cryptography"
else
  [ -x "$PL_VENV/bin/python" ] || "$PY" -m venv "$PL_VENV"
  "$PL_VENV/bin/pip" install -q --disable-pip-version-check "cryptography==50.0.2"
  "$PL_VENV/bin/pip" install -q --disable-pip-version-check --no-deps --force-reinstall "$RELEASE"
fi
umask 027
"$PL_VENV/bin/python" -c 'import prooflayer, cryptography; print("  [OK]   prooflayer", prooflayer.__version__, "cryptography", cryptography.__version__)'

log "Signing keys (created once, never overwritten)"
if [ ! -f "$PL_KEYS/receipt.pem" ]; then
  as_pl "$PL_VENV/bin/python" -m prooflayer key-init \
    --private-key "$PL_KEYS/receipt.pem" --public-keyring "$PL_KEYS/public-keyring.json" >/dev/null
  ok "receipt signing key created"
else
  ok "receipt signing key exists"
fi
if [ ! -f "$PL_KEYS/witness.pem" ]; then
  as_pl "$PL_VENV/bin/python" -m prooflayer witness-init \
    --private-key "$PL_KEYS/witness.pem" --public-key "$PL_KEYS/witness.pub.json" >/dev/null
  ok "separate C03 witness key created"
else
  ok "witness key exists"
fi
chmod 0600 "$PL_KEYS"/*.pem
chmod 0640 "$PL_KEYS"/*.json

log "Configuration $PL_ENV"
if [ ! -f "$PL_ENV" ]; then
  ADMIN=$("$PY" -c 'import secrets; print(secrets.token_urlsafe(32))')
  HMAC=$("$PY" -c 'import secrets; print(secrets.token_urlsafe(48))')
  sed -e "s|@ADMIN_TOKEN@|$ADMIN|" -e "s|@HMAC_SECRET@|$HMAC|" \
    "$PL_RELEASE_ROOT/deploy/vps/prooflayer.env.template" > "$PL_ENV"
  unset ADMIN HMAC
  ok "created with fresh random secrets (never printed)"
else
  ok "kept existing configuration"
fi
chown root:"$PL_USER" "$PL_ENV"
chmod 0640 "$PL_ENV"

if is_test; then
  warn "TEST MODE: systemd units not installed"
  log "Install rehearsal complete. Next: PROOFLAYER_DEPLOY_TEST=1 bash deploy/vps/verify.sh"
  exit 0
fi

log "systemd units"
install -m 0644 "$PL_RELEASE_ROOT/deploy/vps/prooflayer.service" /etc/systemd/system/prooflayer.service
install -m 0644 "$PL_RELEASE_ROOT/deploy/vps/prooflayer-backup.service" /etc/systemd/system/prooflayer-backup.service
install -m 0644 "$PL_RELEASE_ROOT/deploy/vps/prooflayer-backup.timer" /etc/systemd/system/prooflayer-backup.timer
systemctl daemon-reload
systemctl enable prooflayer.service prooflayer-backup.timer >/dev/null
systemctl start prooflayer-backup.timer
ok "service and daily backup timer enabled"

if grep -qE '^(GITHUB_TOKEN=.+|GITHUB_APP_ID=.+)' "$PL_ENV"; then
  systemctl restart prooflayer.service
  sleep 3
  systemctl is-active --quiet prooflayer.service && ok "prooflayer is running" \
    || die "prooflayer did not start: sudo journalctl -u prooflayer -n 50"
else
  warn "GitHub credentials not set yet — the service will not start until you add them:"
  warn "  sudo nano $PL_ENV      (set GITHUB_TOKEN=... or the GITHUB_APP_* lines)"
  warn "  sudo systemctl restart prooflayer"
fi
log "Install complete. Next: sudo bash deploy/vps/verify.sh"
