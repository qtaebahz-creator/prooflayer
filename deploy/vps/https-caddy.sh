#!/usr/bin/env bash
# Step 3 — public HTTPS with automatic Let's Encrypt certificates (needs a domain).
#   sudo bash deploy/vps/https-caddy.sh proof.example.com you@example.com
# Before running: create a DNS "A" record for the domain pointing to this server's IP.
source "$(dirname "$0")/common.sh"
require_root
require_ubuntu_2404
DOMAIN=${1:-}; EMAIL=${2:-}
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] \
  || die "usage: https-caddy.sh <domain> <email>   (domain looks invalid)"
[[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || die "a valid email is required for certificate notices"
is_test && die "https-caddy.sh is not available in TEST MODE"

log "Checking DNS for $DOMAIN"
SERVER_IP=$(curl -4 -fsS https://api.ipify.org || true)
DNS_IP=$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)
if [ -z "$DNS_IP" ] || [ "$DNS_IP" != "$SERVER_IP" ]; then
  die "$DOMAIN resolves to '${DNS_IP:-nothing}', this server is '${SERVER_IP:-unknown}'. Fix the DNS A record, wait a few minutes, retry."
fi
ok "$DOMAIN -> $DNS_IP"

log "Installing Caddy from the official Caddy repository"
if [ ! -f /usr/share/keyrings/caddy-stable-archive-keyring.gpg ]; then
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    > /etc/apt/sources.list.d/caddy-stable.list
fi
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get -y -q install caddy
ok "$(caddy version | head -n1)"

log "Caddyfile"
sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@EMAIL@|$EMAIL|g" \
  "$PL_RELEASE_ROOT/deploy/vps/Caddyfile.template" > /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
systemctl enable caddy >/dev/null
systemctl reload caddy || systemctl restart caddy
ok "Caddy serves https://$DOMAIN -> 127.0.0.1:8080 (only the contract API / Control Center)"
log "Next: sudo bash deploy/vps/verify.sh $DOMAIN"
