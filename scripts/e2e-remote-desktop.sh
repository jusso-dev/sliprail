#!/usr/bin/env bash
# Sets up remote desktop as docs/rdp-gateway.md says, with a real guacd, and opens a real desktop in the console. The desktop is the
# server of FreeRDP, which wants Network Level Authentication and has a certificate, as a Windows host does.
# Run scripts/e2e-linux-install.sh first, with SLIPRAIL_E2E_STATE set to a file for both.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/guide.sh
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
sudo -u sliprail sliprail --env-file /etc/sliprail/sliprail.env doctor | grep -A1 'recordings.storage'
if ss -ltn | grep ':4822' | grep -v '127\.0\.0\.1:4822'; then echo "others can reach guacd" >&2; exit 1; fi

say "Start two desktops, one with a certificate that nobody vouches for"
sudo apt-get install -y -qq xvfb xterm x11-xserver-utils libnss3-tools freerdp3-shadow-x11 winpr3-utils >/dev/null
PASSWORD="Desk-$RANDOM-$RANDOM"
winpr-hash3 -u ops -p "$PASSWORD" -f sam >"$WORK/sam"
openssl req -newkey rsa:2048 -nodes -subj "/CN=$HOST" -keyout "$WORK/key" -out "$WORK/csr" 2>/dev/null
openssl x509 -req -days 2 -in "$WORK/csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial -extfile <(echo "subjectAltName=DNS:$HOST") -out "$WORK/crt" 2>/dev/null
# Without -noreset the colour goes when xsetroot, the first program on the screen, ends.
Xvfb :7 -screen 0 1024x768x24 -noreset >"$WORK/xvfb.log" 2>&1 &
sleep 2
export DISPLAY=:7
xsetroot -solid '#0050c8'
(cd "$WORK" && exec xterm -geometry 90x24+20+20 -fa Monospace -fs 14) >"$WORK/xterm.log" 2>&1 &
desktop() { # desktop <name> <port>
  mkdir -p "$WORK/$1"
  HOME=$WORK/$1 XDG_CONFIG_HOME=$WORK/$1/.config freerdp-shadow-cli3 "/port:$2" "/sam-file:$WORK/sam" /sec:nla /log-level:INFO >>"$WORK/$1.log" 2>&1 &
  LAST=$!
}
listens() { for _ in $(seq 40); do if ss -ltn | grep -q ":$1 "; then return; fi; sleep 0.25; done; echo "no desktop on port $1" >&2; return 1; }
# FreeRDP makes a certificate of its own at the first start. One desktop gets a proper one in its place.
desktop trusted 3389
listens 3389
find "$WORK/trusted" -type f | sed 's/^/    /'
CERTIFICATE=$(find "$WORK/trusted" -name '*.crt' | head -1)
kill "$LAST"
sleep 1
cp "$WORK/crt" "$CERTIFICATE"
cp "$WORK/key" "${CERTIFICATE%.crt}.key"
desktop trusted 3389
desktop untrusted 3390
listens 3389
listens 3390

say "Open them in the console"
mkdir -p "$HOME/.pki/nssdb"
certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password 2>/dev/null || true
certutil -d "sql:$HOME/.pki/nssdb" -A -t C,, -n sliprail-throwaway -i "$TLS/ca.crt" # so that Chrome trusts the console
export SCREENSHOT_DIR=${SCREENSHOT_DIR:-$WORK/screenshots}
mkdir -p "$SCREENSHOT_DIR"
(cd web && SLIPRAIL_URL=$URL SLIPRAIL_ADMIN=you@example.com.au SLIPRAIL_ADMIN_PASSWORD=$ADMIN_PASSWORD RDP_HOST=$HOST RDP_PORT=3389 RDP_UNTRUSTED_PORT=3390 \
  RDP_USER=ops RDP_PASSWORD=$PASSWORD RDP_COLOUR=0,80,200 RDP_TYPED_FILE=$WORK/typed NODE_EXTRA_CA_CERTS=$TLS/ca.crt node --test e2e/remote-desktop.mjs)

say "Look at the recordings"
sudo ls -la /var/lib/sliprail/recordings
for file in $(sudo find /var/lib/sliprail/recordings -name '*.guac*'); do
  if sudo head -c 200 "$file" | grep -aqE '^[0-9]+\.[a-z]+,'; then echo "$file is not encrypted" >&2; exit 1; fi
done
sudo -u sliprail sliprail --env-file /etc/sliprail/sliprail.env doctor | grep -A1 'recordings\.'
say "All of it works."
