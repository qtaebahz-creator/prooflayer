# Shared helpers for the ProofLayer VPS scripts (sourced, not executed).
# PROOFLAYER_DEPLOY_TEST=1 = container rehearsal: no systemd, ufw, sshd or Caddy changes.
set -Eeuo pipefail
umask 027

PL_USER=prooflayer
PL_OPT=/opt/prooflayer
PL_VENV=$PL_OPT/venv
PL_APP=$PL_OPT/app
PL_ETC=/etc/prooflayer
PL_KEYS=$PL_ETC/keys
PL_ENV=$PL_ETC/prooflayer.env
PL_STATE=/var/lib/prooflayer
PL_DATA=$PL_STATE/data
PL_BACKUPS=$PL_STATE/backups
PL_WITNESS=/var/lib/prooflayer-witness
PL_DB=$PL_DATA/prooflayer.sqlite3
PL_TEST=${PROOFLAYER_DEPLOY_TEST:-0}
PL_RELEASE_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

log()  { printf '\n==> %s\n' "$*"; }
ok()   { printf '  [OK]   %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*"; }
die()  { printf '  [STOP] %s\n' "$*" >&2; exit 1; }

require_root() { [ "$(id -u)" -eq 0 ] || die "run with sudo / as root"; }

require_ubuntu_2404() {
  . /etc/os-release
  if [ "${ID:-}" != "ubuntu" ] || [ "${VERSION_ID:-}" != "24.04" ]; then
    die "this package supports Ubuntu 24.04 only (found ${PRETTY_NAME:-unknown})"
  fi
}

is_test() { [ "$PL_TEST" = "1" ]; }

as_pl() { runuser -u "$PL_USER" -- "$@"; }
