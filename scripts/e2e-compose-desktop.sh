#!/usr/bin/env bash
# Sets up remote desktop with Docker Compose as docs/rdp-gateway.md says, and opens a real desktop in the console. It needs Linux with
# Docker, Node.js and Chrome, and `pnpm install` in web.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/guide.sh
source scripts/lib/desktops.sh

HOST=desktop.example.com.au
URL=http://127.0.0.1:8080
WORK=$(mktemp -d)
chmod 755 "$WORK"
TLS=$WORK/ca
mkdir "$TLS"
export SCREENSHOT_DIR=${SCREENSHOT_DIR:-$WORK/screenshots}
finish() {
  if [[ $1 -ne 0 ]]; then
    say "Failed. The logs:"
    docker compose ps -a || true
    docker compose logs --no-color --tail 60 || true
    tail -n 40 "$WORK"/*.log || true
  fi
  docker compose down -v >/dev/null 2>&1 || true
}
trap 'finish $?' EXIT

say "Write .env"
ADMIN_PASSWORD="Quokka-$RANDOM-ferry-$RANDOM"
FILES=COMPOSE_FILE=docker-compose.yml:docker-compose.rdp.yml
grep -qx "$FILES" docs/rdp-gateway.md # as the guide says
sed -E '/^COMPOSE_PROFILES=/d; s/^(SLIPRAIL_DEMO_MODE=).*/\1false/' .env.example >.env
# Only this test needs the third file, because the desktops have no real name.
for service in sliprail guacd; do printf '  %s:\n    extra_hosts: ["%s:host-gateway"]\n' "$service" "$HOST"; done | sed '1i services:' >"$WORK/names.yml"
printf '%s\n' "$FILES:$WORK/names.yml" "SLIPRAIL_VAULT_KEY=$(openssl rand -base64 32)" "SLIPRAIL_AUDIT_HMAC_KEY=$(openssl rand -base64 32)" >>.env

say "Start Sliprail and guacd"
guide docs/rdp-gateway.md "Steps 1 to 3 are" 1
ready
SLIPRAIL_RECOVERY_PASSWORD=$ADMIN_PASSWORD docker compose exec -T -e SLIPRAIL_RECOVERY_PASSWORD sliprail sliprail recover-admin --email you@example.com.au
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Throwaway CA" -keyout "$TLS/ca.key" -out "$TLS/ca.crt" 2>/dev/null
cp "$TLS/ca.crt" your-ca.crt
GUIDE_CHANGES="s/sudo docker restart guacd/docker compose restart guacd sliprail/" guide docs/rdp-gateway.md "### 4. Give the Windows host" 1
rm your-ca.crt

start_desktops
say "Open them in the console"
RDP_RESTART_GUACD="cd .. && docker compose restart guacd" use_desktops you@example.com.au

say "Compare the address of a proxy on this server with the deployment guide"
PROJECT=$(docker compose config --format json | jq -r .name)
GATEWAY=$(bash -c "$(block docs/deployment.md "**With Docker Compose, that address is different.**" 1 | sed "s/inspect sliprail_/inspect ${PROJECT}_/")")
curl -fsS -c "$WORK/jar" -H "Origin: http://localhost:8080" -H 'Content-Type: application/json' -o /dev/null \
  -d "$(jq -n --arg p "$ADMIN_PASSWORD" '{email: "you@example.com.au", password: $p}')" "$URL/api/v1/auth/login"
SEEN=$(curl -fsS -b "$WORK/jar" "$URL/api/v1/audit?limit=200" | jq -r '[.events[] | select(.action | startswith("auth.login")) | .client_ip] | unique | join(" ")')
echo "the guide says $GATEWAY, and Sliprail sees $SEEN"
[[ "$SEEN" == "$GATEWAY" ]]

say "Look at what guacd can reach"
docker compose exec -T guacd sh -c 'id; ls -la /data /data/recordings
  for file in /data/recordings/*.guac; do
    if head -c 1 "$file" >/dev/null 2>&1; then echo "guacd can read $file"; exit 1; fi
    if rm -f "$file" 2>/dev/null; then echo "guacd can delete $file"; exit 1; fi
  done
  if [ -e /data/sliprail.db ] || [ -e /data/vault.key ]; then echo "guacd can see the database"; exit 1; fi'
if ss -ltn | grep ':4822'; then echo "others can reach guacd" >&2; exit 1; fi
docker compose exec -T sliprail sliprail doctor | grep -A1 'recordings\.'
say "All of it works."
