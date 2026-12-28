#!/usr/bin/env bash
# Sets up remote desktop as docs/rdp-gateway.md says, with a real guacd, and opens a real desktop in the console. The desktop is the
# server of FreeRDP, which wants Network Level Authentication and has a certificate, as a Windows host does.
# Run scripts/e2e-linux-install.sh first, with SLIPRAIL_E2E_STATE set to a file for both.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/guide.sh
source scripts/lib/desktops.sh
source "$STATE" # TLS and ADMIN_PASSWORD

HOST=desktop.example.com.au
WORK=$(mktemp -d)
chmod 755 "$WORK"
failed() {
  say "Failed. The logs:"
  sudo docker logs --tail 60 guacd || true
  tail -n 40 "$WORK"/*.log || true
  sudo ls -la /var/lib/sliprail /var/lib/sliprail/recordings || true
  sudo journalctl -u sliprail --no-pager -n 30 || true
}
trap 'code=$?; if [[ $code -ne 0 ]]; then failed; fi' EXIT

say "Set up guacd"
guide docs/rdp-gateway.md "### 1. Share" 1
GUIDE_CHANGES="s/docker run -d/docker run -d --add-host $HOST:host-gateway/" guide docs/rdp-gateway.md "### 2. Run guacd" 1
echo "SLIPRAIL_GUACD_ADDR=127.0.0.1:4822" | sudo tee -a /etc/sliprail/sliprail.env
guide docs/rdp-gateway.md "### 3. Tell Sliprail" 1
ready
cp "$TLS/ca.crt" your-ca.crt
guide docs/rdp-gateway.md "### 4. Give the Windows host" 1
rm your-ca.crt
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor | grep -A1 'recordings.storage'
if ss -ltn | grep ':4822' | grep -v '127\.0\.0\.1:4822'; then echo "others can reach guacd" >&2; exit 1; fi

echo "127.0.0.1 $HOST" | sudo tee -a /etc/hosts >/dev/null # Sliprail tests the connection itself
start_desktops

say "Open them in the console"
export SCREENSHOT_DIR=${SCREENSHOT_DIR:-$WORK/screenshots}
RDP_RESTART_GUACD="sudo docker restart guacd" use_desktops you@example.com.au

say "Look at the recordings"
sudo ls -la /var/lib/sliprail/recordings
for file in $(sudo find /var/lib/sliprail/recordings -name '*.guac*'); do
  if sudo head -c 200 "$file" | grep -aqE '^[0-9]+\.[a-z]+,'; then echo "$file is not encrypted" >&2; exit 1; fi
done
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor | grep -A1 'recordings\.'
say "All of it works."
