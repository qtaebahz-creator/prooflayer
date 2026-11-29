#!/usr/bin/env bash
# Step 4 — verify the server. Read-only except for one backup run and a temporary integration test.
#   sudo bash deploy/vps/verify.sh [domain]
# Writes /var/lib/prooflayer/verify-report.json. Exit code 0 only when there is no FAIL.
source "$(dirname "$0")/common.sh"
set +e
require_root
DOMAIN=${1:-}
PASS=0; FAIL=0; SKIP=0; RESULTS=()
check() { # id status detail
  RESULTS+=("$1|$2|$3")
  case "$2" in PASS) PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1";;
               SKIP) SKIP=$((SKIP+1)); printf '  [SKIP] %s — %s\n' "$1" "$3";;
               *)    FAIL=$((FAIL+1)); printf '  [FAIL] %s — %s\n' "$1" "$3";; esac
}
# Each test runs in a subshell so an "exit 1" inside it fails that check only.
t() { if ( eval "$2" ) >/dev/null 2>&1; then check "$1" PASS ""; else check "$1" FAIL "$3"; fi; }
http_json() { curl -s -m 5 "$@"; }
ADMIN=$(grep -E '^PROOFLAYER_UI_ADMIN_TOKEN=' "$PL_ENV" 2>/dev/null | cut -d= -f2-)
TEST_PID=""

log "1. Files, users and permissions"
t V01.service_user_no_shell '[ "$(getent passwd $PL_USER | cut -d: -f7)" = /usr/sbin/nologin ]' "user missing or has a login shell"
t V02.python_311_plus "$PL_VENV/bin/python -c 'import sys; assert sys.version_info >= (3,11)'" "venv python too old or missing"
t V03.prooflayer_importable "$PL_VENV/bin/python -c 'import prooflayer.witness'" "package not installed"
t V04.env_root_prooflayer_0640 '[ "$(stat -c %U:%G:%a $PL_ENV)" = "root:$PL_USER:640" ]' "$(stat -c %U:%G:%a $PL_ENV 2>&1)"
t V05.private_keys_0600_owner 'for k in $PL_KEYS/*.pem; do [ "$(stat -c %U:%a $k)" = "$PL_USER:600" ] || exit 1; done' "a private key has wrong owner/mode"
t V06.keys_dir_0700 '[ "$(stat -c %U:%a $PL_KEYS)" = "$PL_USER:700" ]' "keys dir permissions"
t V07.witness_outside_data '[ -d $PL_WITNESS ] && case $PL_WITNESS in $PL_DATA*) exit 1;; esac' "witness dir inside data dir"
t V07b.state_dirs_0700 'for d in $PL_STATE $PL_DATA $PL_BACKUPS $PL_WITNESS; do [ "$(stat -c %U:%a $d)" = "$PL_USER:700" ] || exit 1; done' "a state/witness directory is not prooflayer:700"
t V08.release_not_writable_by_service '! runuser -u $PL_USER -- test -w $PL_APP/src' "service user can modify code"
t V09.admin_token_strong '[ ${#ADMIN} -ge 32 ]' "admin token missing or shorter than 32"

log "2. Service"
if is_test; then
  log "   TEST MODE: starting pilot in the foreground sandbox (dummy GitHub token, never contacts GitHub)"
  ( set -a; . "$PL_ENV"; set +a; export GITHUB_TOKEN=test-only-not-a-real-token
    cd "$PL_STATE" && exec runuser -u "$PL_USER" --preserve-environment -- "$PL_VENV/bin/python" -m prooflayer pilot-github \
      --host 127.0.0.1 --database "$PL_DB" --backup-directory "$PL_BACKUPS" ) > "$PL_STATE/test-run.log" 2>&1 &
  TEST_PID=$!
  for _ in $(seq 1 30); do curl -s -m 1 http://127.0.0.1:8080/health >/dev/null 2>&1 && break; sleep 1; done
  check V10.systemd_active SKIP "test mode"
  check V11.systemd_enabled SKIP "test mode"
else
  t V10.systemd_active 'systemctl is-active --quiet prooflayer' "not running: journalctl -u prooflayer -n 50"
  t V11.systemd_enabled 'systemctl is-enabled --quiet prooflayer' "not enabled at boot"
fi

log "3. Network exposure"
if command -v ss >/dev/null; then
  LISTEN=$(ss -Hltn | awk '{print $4}')
  t V12.app_ports_loopback_only '! echo "$LISTEN" | grep -E ":(8080|8081|8082)$" | grep -vqE "^(127\.0\.0\.1|\[::1\]):"' "8080-8082 reachable beyond loopback"
  t V13.app_ports_listening 'for p in 8080 8081 8082; do echo "$LISTEN" | grep -qE "^127\.0\.0\.1:$p$" || exit 1; done' "a pilot port is not listening"
  t V14.no_unexpected_public_ports '! echo "$LISTEN" | grep -E "^(0\.0\.0\.0|\*|\[::\]):" | grep -vqE ":(22|80|443)$"' "$(echo "$LISTEN" | grep -E '^(0\.0\.0\.0|\*|\[::\]):' | tr '\n' ' ')"
else
  if is_test; then check V12.app_ports_loopback_only SKIP "ss missing"; check V13.app_ports_listening SKIP "ss missing"; check V14.no_unexpected_public_ports SKIP "ss missing"
  else check V12.app_ports_loopback_only FAIL "install iproute2"; fi
fi
if is_test; then
  check V15.firewall_active SKIP "test mode"; check V16.ssh_password_off SKIP "test mode"; check V17.fail2ban SKIP "test mode"
else
  t V15.firewall_active 'ufw status | grep -q "Status: active" && ! ufw status | grep -qE "^(8080|8081|8082)"' "ufw inactive or app port allowed"
  t V16.ssh_password_off '[ "$(sshd -T 2>/dev/null | awk "/^passwordauthentication /{print \$2}")" = no ]' "SSH password login still enabled"
  t V17.fail2ban 'systemctl is-active --quiet fail2ban' "fail2ban not running"
fi

log "4. Application behaviour"
HEALTH=$(http_json http://127.0.0.1:8080/health)
t V18.health_ok '[ "$(echo "$HEALTH" | python3 -c "import json,sys;print(json.load(sys.stdin)[\"status\"])")" = ok ]' "health: $HEALTH"
t V19.witness_ok '[ "$(echo "$HEALTH" | python3 -c "import json,sys;print(json.load(sys.stdin)[\"witness\"][\"status\"])")" = ok ]' "C03 witness not attached or degraded"
t V20.api_requires_token '[ "$(curl -s -o /dev/null -w %{http_code} -m 5 http://127.0.0.1:8080/v1/contracts/x)" = 401 ]' "GET /v1 without token is not 401"
t V21.api_rejects_wrong_token '[ "$(curl -s -o /dev/null -w %{http_code} -m 5 -H "X-ProofLayer-Admin-Token: wrong-token-value-000000" -X POST http://127.0.0.1:8080/v1/contracts -d {})" = 401 ]' "wrong token accepted"
t V22.api_accepts_admin_token '[ "$(curl -s -o /dev/null -w %{http_code} -m 5 -H "X-ProofLayer-Admin-Token: $ADMIN" http://127.0.0.1:8080/v1/contracts/does-not-exist)" = 404 ]' "admin token not accepted"
WITNESSED=$(sqlite3 "file:$PL_DB?mode=ro" "SELECT COUNT(*) FROM events" 2>/dev/null || echo "?")

log "5. Backup"
t V23.backup_runs "runuser -u $PL_USER -- $PL_VENV/bin/python $PL_APP/deploy/vps/backup.py" "backup.py failed"
if is_test; then check V24.backup_timer SKIP "test mode"; else
  t V24.backup_timer 'systemctl is-active --quiet prooflayer-backup.timer' "daily backup timer not active"; fi

log "6. Public HTTPS"
if [ -n "$DOMAIN" ] && ! is_test; then
  t V25.https_health "curl -fsS -m 10 https://$DOMAIN/health | grep -q '\"status\": *\"ok\"'" "https://$DOMAIN/health unreachable"
  t V26.http_redirects "[ \"\$(curl -s -o /dev/null -w %{http_code} -m 10 http://$DOMAIN/health)\" = 308 ]" "http does not redirect to https"
  t V27.hsts_header "curl -sI -m 10 https://$DOMAIN/health | grep -qi strict-transport-security" "HSTS header missing"
  t V28.public_api_requires_token "[ \"\$(curl -s -o /dev/null -w %{http_code} -m 10 https://$DOMAIN/v1/contracts/x)\" = 401 ]" "public API without token is not 401"
  t V29.mcp_ports_not_public "! curl -s -m 5 http://$DOMAIN:8081/ >/dev/null" "port 8081 reachable from outside"
else
  check V25.https SKIP "no domain given (run: verify.sh <domain> after https-caddy.sh)"
fi

log "7. Integration test (phase 222, temporary directory, separate ports)"
t V30.phase222_integration "runuser -u $PL_USER -- env PYTHONPATH=$PL_APP/src $PL_VENV/bin/python $PL_APP/scripts/phase222_integration.py --report $PL_STATE/phase222-server-report.json" "see $PL_STATE/phase222-server-report.json"

if [ -n "$TEST_PID" ]; then kill "$TEST_PID" 2>/dev/null; wait "$TEST_PID" 2>/dev/null; fi

printf '%s\n' "${RESULTS[@]}" | python3 -c '
import json,sys,platform,datetime
rows=[l.rstrip("\n").split("|",2) for l in sys.stdin if l.strip()]
out={"format":"prooflayer-vps-verify/0.1","ranAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),
     "host":platform.node(),"platform":platform.platform(),"testMode":sys.argv[1]=="1",
     "result":"PASS" if all(r[1]!="FAIL" for r in rows) else "FAIL",
     "witnessedEvents":sys.argv[2],"checks":[{"id":a,"status":b,"detail":c} for a,b,c in rows]}
open(sys.argv[3],"w").write(json.dumps(out,indent=2)+"\n")' "$PL_TEST" "$WITNESSED" "$PL_STATE/verify-report.json"
chown "$PL_USER:$PL_USER" "$PL_STATE/verify-report.json"

printf '\nRESULT: %s   PASS=%d FAIL=%d SKIP=%d\n' "$([ $FAIL -eq 0 ] && echo PASS || echo FAIL)" $PASS $FAIL $SKIP
printf 'Events in the ledger now: %s  (write this number down OFF the server; later set PROOFLAYER_WITNESS_MIN_EVENTS to it)\n' "$WITNESSED"
printf 'Report: %s/verify-report.json\n' "$PL_STATE"
[ $FAIL -eq 0 ]
