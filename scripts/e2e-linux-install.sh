#!/usr/bin/env bash
# Installs Sliprail as docs/deployment.md says for systemd, with nginx and TLS in front. Then it uses it, and backs it up and restores it
# as docs/operations.md says. The commands come out of the guides, so a mistake in them fails here.
# It works on Ubuntu, Debian, and the family of Red Hat Enterprise Linux.
# This changes the machine that it runs on, so use one that you can throw away.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib/guide.sh

trap 'code=$?; if [[ $code -ne 0 ]]; then say "Failed. The log of the server:"; sudo journalctl -u sliprail --no-pager -n 60 || true; fi' EXIT

say "Install the program and the service"
guide docs/deployment.md "### With systemd" 1
VAULT_KEY=$(openssl rand -base64 32) AUDIT_KEY=$(openssl rand -base64 32)
sudo sed -i -e "s|^SLIPRAIL_VAULT_KEY=.*|SLIPRAIL_VAULT_KEY=$VAULT_KEY|" -e "s|^SLIPRAIL_AUDIT_HMAC_KEY=.*|SLIPRAIL_AUDIT_HMAC_KEY=$AUDIT_KEY|" \
  -e 's|^SLIPRAIL_AUTH_MODE=.*|SLIPRAIL_AUTH_MODE=local|' -e '/^SLIPRAIL_OIDC_/d' /etc/sliprail/sliprail.env
if sudo grep -n '^[^#].*REPLACE' /etc/sliprail/sliprail.env; then
  echo "a value still has to be replaced" >&2
  exit 1
fi

say "Put nginx with TLS in front"
echo "127.0.0.1 $NAME" | sudo tee -a /etc/hosts >/dev/null
TLS=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Throwaway CA" -keyout "$TLS/ca.key" -out "$TLS/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$NAME" -keyout "$TLS/key" -out "$TLS/csr" 2>/dev/null
openssl x509 -req -days 2 -in "$TLS/csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial -extfile <(echo "subjectAltName=DNS:$NAME") -out "$TLS/crt" 2>/dev/null
if command -v dnf >/dev/null; then
  SSHD=sshd
  sudo dnf install -y -q nginx openssh-server openssh-clients jq >/dev/null
  sudo install -m 0644 "$TLS/ca.crt" /etc/pki/ca-trust/source/anchors/sliprail-throwaway.crt
  sudo update-ca-trust
else
  SSHD=ssh
  sudo apt-get update -qq
  sudo apt-get install -y -qq nginx openssh-server jq >/dev/null
  sudo install -m 0644 "$TLS/ca.crt" /usr/local/share/ca-certificates/sliprail-throwaway.crt
  sudo update-ca-certificates >/dev/null
fi
sudo install -m 0644 "$TLS/crt" /etc/ssl/certs/sliprail.fullchain.pem
sudo install -d -m 0700 /etc/ssl/private # Red Hat has no such folder
sudo install -m 0600 "$TLS/key" /etc/ssl/private/sliprail.privkey.pem
# The machines of GitHub come with nginx. Updating it can leave one that systemd does not know about, and that keeps the ports.
sudo systemctl stop nginx
sudo pkill -x nginx || true
for _ in $(seq 40); do if ! pgrep -x nginx >/dev/null; then break; fi; sleep 0.25; done
sudo install -m 0644 deploy/nginx/sliprail.conf /etc/nginx/conf.d/sliprail.conf
# On some of them, another program has port 443 of 127.0.0.2. Then nginx cannot have it on all addresses.
if ss -ltn | grep -q ' 127\.0\.0\.2:443 '; then sudo sed -i 's/listen 443 /listen 127.0.0.1:443 /' /etc/nginx/conf.d/sliprail.conf; fi
sudo nginx -t
sudo systemctl start nginx || { sudo journalctl -u nginx --no-pager -n 30; sudo ss -ltnp; exit 1; }

say "Start the server"
guide docs/deployment.md "### With systemd" 2 | tail -25
ready
systemd-analyze security sliprail --no-pager | tail -1 || true

say "Create the first administrator"
export SLIPRAIL_RECOVERY_PASSWORD="kelp-lantern-orbit-$RANDOM-$RANDOM"
guide docs/deployment.md "With systemd:" 1

say "Check the installation"
guide docs/deployment.md "## 5. Check the installation" 2 || echo "(warnings are expected at this point)"

say "Add two people and a target"
COOKIES=$(mktemp)
api() { # api <method> <path> [json]
  curl -fsS -b "$COOKIES" -c "$COOKIES" -H "Origin: $URL" -H 'Content-Type: application/json' -X "$1" "$URL/api/v1/$2" ${3:+-d "$3"}
}
api POST auth/login "$(jq -n --arg p "$SLIPRAIL_RECOVERY_PASSWORD" '{email: "you@example.com.au", password: $p}')" >/dev/null
PASSWORD="magpie-harbour-wattle-$RANDOM"
for person in olga:operator adam:approver; do
  api POST users "$(jq -n --arg n "${person%:*}" --arg r "${person#*:}" --arg p "$PASSWORD" '{display_name: $n, email: ($n + "@example.com.au"), role: $r, password: $p}')" >/dev/null
done
sudo useradd --create-home --shell /bin/bash ops
ssh-keygen -q -t ed25519 -N '' -f "$TLS/ops"
sudo install -d -o ops -g ops -m 0700 /home/ops/.ssh
sudo install -o ops -g ops -m 0600 "$TLS/ops.pub" /home/ops/.ssh/authorized_keys
sudo systemctl start $SSHD
CREDENTIAL=$(api POST credentials "$(jq -n --rawfile k "$TLS/ops" '{name: "ops key", provider: "local", kind: "ssh_private_key", username: "ops", private_key: $k}')" | jq -r .credential.id)
HOST_KEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
api POST targets "$(jq -n --arg c "$CREDENTIAL" --arg h "$HOST_KEY" '{name: "syd-app-01", protocol: "ssh", environment: "production", hostname: "127.0.0.1", port: 22,
  eam_tier: 1, credential_id: $c, host_key_fingerprint: $h, require_approval: true, approvals_required: 1, require_ticket: false}')" >/dev/null

say "Request access, approve it, and connect with an SSH client"
export SLIPRAIL_CLI_PASSWORD=$PASSWORD
as() { # as <person> <arguments of sliprail cli>
  local home
  home=$TLS/$1; shift
  mkdir -p "$home"
  HOME=$home XDG_CONFIG_HOME=$home /usr/local/bin/sliprail cli "$@"
}
for person in olga adam; do as $person login --server "$URL" --email $person@example.com.au; done
as olga request --target syd-app-01 --duration 15 --reason "Look at the disk"
REQUEST=$(api GET 'requests?limit=5' | jq -r '.requests[0].id')
as adam approve --id "$REQUEST" --note "Fine"
printf 'df -h / | tail -1\necho sum-$((40+2))\nexit\n' | as olga ssh --grant "$REQUEST" | tee "$TLS/session"
grep -q sum-42 "$TLS/session"
session() { api GET 'sessions?limit=5' | jq -r '.sessions[0] | "\(.id) \(.status) \(.command_count)"'; }
for _ in $(seq 20); do read -r SESSION STATUS COMMANDS <<<"$(session)"; [[ "$STATUS" == active ]] || break; sleep 0.5; done
echo "session $SESSION: $STATUS, $COMMANDS commands"
[[ "$COMMANDS" -ge 2 ]]
sudo ls -la /var/lib/sliprail /var/lib/sliprail/recordings

say "Back up, check the backup, and restore it"
guide docs/operations.md "**With systemd**, run each command" 1 | tail -1
guide docs/operations.md "**With systemd**, this backs up" 1
[[ "$(systemctl show -p Result --value sliprail-backup.service)" == success ]]
systemctl list-timers --no-pager sliprail-backup.timer
sudo journalctl -u sliprail-backup --no-pager | tail -5
sudo ls -la /var/backups/sliprail /var/backups/sliprail/recordings
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor | grep -E 'PASS.*backup\.recent'
COPY=$(sudo find /var/backups/sliprail -name 'sliprail-*Z.db' | sort | tail -1)
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env restore-check --db "$COPY" --recordings-dir /var/backups/sliprail/recordings --require-vault-key
api POST credentials '{"name": "added after the backup", "provider": "local", "kind": "ssh_password", "username": "x", "password": "not-in-the-backup"}' >/dev/null
guide docs/operations.md "### Restore" 1
ready
api GET credentials | jq -r '.credentials[].name' | tee "$TLS/credentials"
grep -q '^ops key$' "$TLS/credentials"
if grep -q 'added after' "$TLS/credentials"; then echo "the backup was not restored" >&2; exit 1; fi
[[ "$(session)" == "$SESSION $STATUS $COMMANDS" ]]
as adam login --server "$URL" --email adam@example.com.au
as adam transcript --session "$SESSION" --out "$TLS/transcript"
grep -q sum-42 "$TLS/transcript" # so the recording can still be opened

say "Upgrade, change the vault key, and delete old recordings"
on_server() { sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env "$@"; }
still_works() { # the credential and the earlier recording can still be opened, and a new session is recorded
  printf 'echo sum-$((40+3))\nexit\n' | as olga ssh --grant "$REQUEST" | grep -q sum-43
  as adam transcript --session "$SESSION" --out "$TLS/again"
  grep -q sum-42 "$TLS/again"
}
sudo install -m 0755 bin/sliprail /usr/local/bin/sliprail # while it runs
sudo systemctl restart sliprail
ready
still_works
# As docs/operations.md says under "Change the vault key".
sudo systemctl start sliprail-backup.service
sudo systemctl stop sliprail
NEW_KEY=$(openssl rand -base64 32)
echo "SLIPRAIL_NEW_VAULT_KEY=$NEW_KEY" | sudo tee -a /etc/sliprail/sliprail.env >/dev/null
on_server rotate-vault-key
sudo sed -i -e "s|^SLIPRAIL_VAULT_KEY=.*|SLIPRAIL_VAULT_KEY=$NEW_KEY|" -e '/^SLIPRAIL_NEW_VAULT_KEY=/d' /etc/sliprail/sliprail.env
sudo systemctl start sliprail
ready
still_works
on_server prune-recordings --older-than-days 365 --dry-run
on_server verify-audit --db /var/lib/sliprail/sliprail.db

say "Stop it"
time sudo systemctl stop sliprail
[[ "$(systemctl show -p Result --value sliprail)" == success ]]
if sudo journalctl -u sliprail --no-pager | grep -iE 'panic|permission denied|read-only file system'; then exit 1; fi
if [[ -n "$STATE" ]]; then
  sudo systemctl start sliprail
  ready
  (umask 077; printf 'TLS=%q\nADMIN_PASSWORD=%q\n' "$TLS" "$SLIPRAIL_RECOVERY_PASSWORD" >"$STATE")
fi
say "All of it works."
