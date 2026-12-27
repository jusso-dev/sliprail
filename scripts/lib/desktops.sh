# Two real desktops, and the browser test that uses them. For the scripts beside this folder. The caller sets HOST (the name of the
# desktops), WORK (a new folder), TLS (a folder with ca.crt and ca.key), URL and ADMIN_PASSWORD.

start_desktops() {
  say "Start two desktops, one with a certificate that nobody vouches for"
  sudo apt-get install -y -qq xvfb xterm x11-xserver-utils libnss3-tools freerdp3-shadow-x11 winpr3-utils >/dev/null
  PASSWORD="Desk-$RANDOM-$RANDOM"
  winpr-hash3 -u ops -p "$PASSWORD" -f sam >"$WORK/sam"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$HOST" -keyout "$WORK/key" -out "$WORK/csr" 2>/dev/null
  openssl x509 -req -days 90 -in "$WORK/csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial -extfile <(echo "subjectAltName=DNS:$HOST") -out "$WORK/crt" 2>/dev/null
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
}

# use_desktops <email of the administrator>: opens the desktops in the console.
use_desktops() {
  mkdir -p "$HOME/.pki/nssdb"
  certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password 2>/dev/null || true
  certutil -d "sql:$HOME/.pki/nssdb" -A -t C,, -n sliprail-throwaway -i "$TLS/ca.crt" # so that Chrome trusts the console
  mkdir -p "$SCREENSHOT_DIR"
  (cd web && SLIPRAIL_URL=$URL SLIPRAIL_ADMIN=$1 SLIPRAIL_ADMIN_PASSWORD=$ADMIN_PASSWORD RDP_HOST=$HOST RDP_PORT=3389 RDP_UNTRUSTED_PORT=3390 \
    RDP_USER=ops RDP_PASSWORD=$PASSWORD RDP_COLOUR=0,80,200 RDP_TYPED_FILE=$WORK/typed NODE_EXTRA_CA_CERTS=$TLS/ca.crt node --test e2e/remote-desktop.mjs)
}
