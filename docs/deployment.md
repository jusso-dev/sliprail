# Deploy Sliprail

Sliprail is one program with a SQLite database. Run it on infrastructure you control in Australia: a virtual machine in Azure Australia East or AWS Sydney, a private cloud, or your own server.

This guide takes you from nothing to a first recorded session. For day-to-day work afterwards, see [Run Sliprail](operations.md). For what is recorded and how rules work, see [Sessions and recordings](sessions.md).

## Before you start

You need:

- A Linux server with an encrypted disk, and a name such as `pam.example.com.au` that points to it
- A TLS certificate, or a server that Caddy can get one for
- Docker Compose 2.24 or later, or Go 1.27, Node.js 22, and pnpm to build the program
- Permission to register an application in Microsoft Entra ID, if people will sign in with it

**How big the server should be.** Two processor cores and 2 GB of memory are enough to run Sliprail with its default limit of 50 sessions at once. In a test, 60 people signed in together with passwords, and then 50 SSH sessions were open at once, ten of them with a lot of output. That took less than 600 MB of memory on one core, but some people waited 13 seconds to sign in. Building the program on the server needs more than running it.

Remote desktops need more, because guacd draws them. In a test with 20 desktops of 1024 by 768 that changed all the time, each took about 22 MB of memory and an eighth of a processor core. A desktop that hardly changes takes almost no processor time.

**How much disk space.** The recording of an SSH session is about one and a half times the size of the text that was on the screen, and 64 MB at most. Remote desktop recordings can be much larger: a desktop that changed all the time wrote about 100 MB a minute, and one that hardly changed almost nothing. [Run Sliprail](operations.md) says how to delete old recordings. The audit log grows too, and is never deleted. A million events take about 1 GB.

The console works in current versions of Chrome, Edge, Firefox, and Safari.

Open port 443 to the people who will use Sliprail. Open port 22222 as well if they will use their own SSH client. The Sliprail server needs to reach each target.

Red Hat Enterprise Linux and Fedora block both ports at first. Open them with:

```sh
sudo firewall-cmd --permanent --add-service=https
sudo firewall-cmd --permanent --add-port=22222/tcp
sudo firewall-cmd --reload
```

## 1. Create two keys

```sh
openssl rand -base64 32   # SLIPRAIL_VAULT_KEY
openssl rand -base64 32   # SLIPRAIL_AUDIT_HMAC_KEY
```

The **vault key** encrypts stored credentials and recordings. If you lose it, they cannot be recovered. The **audit key** signs the audit log, so that someone who can change the database cannot rebuild the log without being noticed.

Keep both in your password manager or secret store, apart from the database and its backups.

The audit key is optional. You can add it later, and it then protects the entries before it too. Once it is set, Sliprail does not start without it.

## 2. Start the server

### With Docker Compose

Copy the example settings:

```sh
cp .env.example .env
chmod 600 .env
```

In `.env`, delete the `COMPOSE_PROFILES=demo` line and set:

```env
SLIPRAIL_HTTP_PUBLISH=127.0.0.1:8080
SLIPRAIL_BASE_URL=https://pam.example.com.au
SLIPRAIL_ORG_NAME=Example Pty Ltd
SLIPRAIL_DEMO_MODE=false
SLIPRAIL_COOKIE_SECURE=true
SLIPRAIL_SSH_PUBLIC_HOST=pam.example.com.au
SLIPRAIL_SSH_STRICT_HOST_KEY=true
SLIPRAIL_VAULT_KEY=<vault key>
SLIPRAIL_AUDIT_HMAC_KEY=<audit key>
```

`.env.example` explains every other setting. Put single quotes around a value that contains `$`, because Compose otherwise reads it as a variable.

```sh
docker compose config   # shows what the server will get, including secrets
docker compose up --build -d
```

### With systemd

Build the program with `make build`, then install it from the same folder:

```sh
sudo useradd --system --user-group --home-dir /var/lib/sliprail --shell /usr/sbin/nologin sliprail
sudo install -d -o sliprail -g sliprail -m 0700 /var/lib/sliprail
sudo install -d -o root -g sliprail -m 0750 /etc/sliprail
sudo install -m 0755 bin/sliprail /usr/local/bin/sliprail
sudo install -o root -g sliprail -m 0640 deploy/systemd/sliprail.env.example /etc/sliprail/sliprail.env
sudo install -m 0644 deploy/systemd/sliprail.service /etc/systemd/system/sliprail.service
```

Edit `/etc/sliprail/sliprail.env` and replace every value that starts with `REPLACE`. Then start it:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sliprail
sudo journalctl -u sliprail
```

## 3. Put TLS in front

Sliprail serves plain HTTP, so it needs a reverse proxy for TLS. [`deploy/caddy/Caddyfile`](../deploy/caddy/Caddyfile) and [`deploy/nginx/sliprail.conf`](../deploy/nginx/sliprail.conf) are ready to use once you change the host name. Both pass on WebSocket connections, which terminals and `kubectl exec` need, and keep metrics on private networks.

With another proxy, check that it adds the client address to `X-Forwarded-For` itself. Otherwise people can make up an address, and get past the network limits of a target. If the proxy also sends an `X-Real-IP` with a different address, the server log has a warning.

On Red Hat Enterprise Linux and Fedora, SELinux does not let nginx connect to Sliprail, and the console answers with "502 Bad Gateway". Allow it with `sudo setsebool -P httpd_can_network_connect on`.

Then tell Sliprail to believe the client address that the proxy reports, and only that proxy:

```env
SLIPRAIL_TRUST_PROXY=true
SLIPRAIL_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128
```

**With Docker Compose, that address is different.** A proxy on the same host reaches the container through the Docker gateway. Find it, and use it instead:

```sh
docker network inspect sliprail_sliprail_internal --format '{{(index .IPAM.Config 0).Gateway}}'
```

```env
SLIPRAIL_TRUSTED_PROXY_CIDRS=172.18.0.1/32
```

The first part of the network name is the name of your project folder. If the address is wrong, everyone appears to come from the proxy. Network limits on targets then stop working, and the server logs a warning.

## 4. Set up sign-in

### Microsoft Entra ID

1. Register a web application in your tenant.
2. Add this redirect URI: `https://pam.example.com.au/api/v1/auth/oidc/callback`
3. Under **Token configuration**, add the `email` and `amr` claims to the ID token, and a groups claim. You can use app roles named `sliprail.admin`, `sliprail.approver`, and `sliprail.auditor` instead of groups. `amr` says how someone signed in. Entra leaves it out unless you ask for it, and then `SLIPRAIL_OIDC_REQUIRE_MFA=true` refuses everyone. If it is not in the list of claims, add `{"name": "amr", "essential": false}` to `optionalClaims` > `idToken` in the manifest of the application.
4. Add a Conditional Access policy that requires phishing-resistant MFA for this application.
5. Add these settings and restart Sliprail:

```env
SLIPRAIL_AUTH_MODE=oidc
SLIPRAIL_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
SLIPRAIL_OIDC_CLIENT_ID=<application-client-id>
SLIPRAIL_OIDC_CLIENT_SECRET=<client-secret>
SLIPRAIL_OIDC_REDIRECT_URL=https://pam.example.com.au/api/v1/auth/oidc/callback
SLIPRAIL_OIDC_ADMIN_GROUP=<group-id-or-name>
SLIPRAIL_OIDC_APPROVER_GROUP=<group-id-or-name>
SLIPRAIL_OIDC_AUDITOR_GROUP=<group-id-or-name>
SLIPRAIL_OIDC_ALLOWED_TENANT_ID=<tenant-id>
SLIPRAIL_OIDC_REQUIRE_MFA=true
```

Anyone else who signs in is an operator, who can request access but not approve it. The last two settings refuse people from other tenants and sign-ins without MFA.

The first administrator is whoever signs in as a member of the admin group. Have at least two, because administrators review each other's access. If that person only becomes an operator, or cannot sign in, the server log says why, with the groups that arrived.

### Another identity provider

Sliprail works with any provider that supports OpenID Connect with a client secret and PKCE. Everything it needs must be in the ID token: `email`, and the groups in a claim named `groups`. Use the settings above, with these differences:

| Setting | What to do |
| --- | --- |
| `SLIPRAIL_OIDC_ISSUER` | The address that comes before `/.well-known/openid-configuration` |
| `SLIPRAIL_OIDC_SCOPES` | The default is `openid profile email`. Add the scope for groups if your provider has one, such as `openid profile email groups` |
| `SLIPRAIL_OIDC_ALLOWED_TENANT_ID` | Leave it out. Only Entra ID has tenants |
| `SLIPRAIL_OIDC_REQUIRE_MFA` | Set `true` only if the provider sends an `amr` claim. It must contain `mfa`, a passkey (`fido`), or two kinds of proof, such as `pwd` and `otp`. Otherwise require MFA for this application in the provider itself |

**Keycloak**, tested with version 26, needs three things that it does not do by itself:

1. Create a client with **Client authentication** turned on, and add the redirect URI from step 2 above to **Valid redirect URIs**. The secret is under **Credentials** of the client. The issuer is `https://<your Keycloak>/realms/<your realm>`.
2. Keycloak sends no groups. In the client, open **Client scopes**, then the scope that ends in `-dedicated`, and add a mapper of the type **Group Membership**. Set **Token Claim Name** to `groups`, and turn off **Full group path**. Otherwise a group arrives as `/sliprail-admins`, with a slash in front, and nobody becomes an administrator.
3. Turn on **Email verified** for each person. Sliprail refuses an address that the provider has not confirmed, and Keycloak leaves this off for accounts that an administrator creates.

### Local accounts

Set `SLIPRAIL_AUTH_MODE=local`, or `hybrid` to allow both, and restart Sliprail. The example for systemd starts with `oidc`, which accepts no Sliprail passwords.

Then create the first administrator on the server. Passwords need at least 15 characters.

```sh
read -rsp 'New password: ' SLIPRAIL_RECOVERY_PASSWORD; export SLIPRAIL_RECOVERY_PASSWORD
```

With Docker Compose:

```sh
docker compose run --rm -e SLIPRAIL_RECOVERY_PASSWORD sliprail \
  recover-admin --email you@example.com.au
```

With systemd:

```sh
sudo -u sliprail --preserve-env=SLIPRAIL_RECOVERY_PASSWORD \
  /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env recover-admin --email you@example.com.au
```

Sign in, select your name and then **Password and MFA** to turn on MFA, and add everyone else under **Users**.

## 5. Check the installation

```sh
docker compose exec sliprail sliprail doctor --strict
```

With systemd:

```sh
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor --strict
```

The same checks are under **Compliance** > **Server checks**.

Each warning says what to do. Expect some until you have finished setting up.

Until the first session, the **Overview** page shows an administrator which of the steps below are done and what comes next.

## 6. Connect the first target

1. Under **Credentials**, add the password or private key for an account on the target. Give that account only the rights that the work needs. For a password or token, fill in **Use only for these hosts**, so that nobody can point a target at another server and capture it.
2. Under **Targets**, add the server and attach the credential.
3. Edit the target, select **Read it from the host** beside the host key, and compare the fingerprint with the server's own (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). You can also enter the fingerprint of any other host key of that server yourself. Save it, so that Sliprail refuses to connect to an impostor. Outside demo mode, nobody can connect until it is saved.
4. As an operator, request access. As someone else, approve it.
5. As the operator, open a terminal and run a command. Then play back the recording under **Sessions**.

Once this works, block direct access to the target from everywhere except Sliprail. Until you do, people can still go around it.

## 7. Choose who asks and who approves

Without a limit, every operator can ask for a target, and every approver and administrator can approve it. To change that, edit the target and open **Advanced settings**:

- **Who can ask for access** limits who can request it, also in an emergency.
- **Who can approve** limits who can approve, deny, and extend it, and who gets the email. Those people also need the approver or administrator role. Everyone with the role can still end access and review emergency use.

Separate the entries with commas. Each one is:

| Entry | Means |
| --- | --- |
| `sam@example.com.au` | One person |
| `*@sre.example.com.au` | Everyone with an address in that domain |
| `group:Database Owners` | Everyone in that group, or with that app role, at your identity provider |

To see how your identity provider writes a group, open **Users**, then the menu beside a person, then **Groups**. Entra ID sends the ID of a group instead of its name, unless you set it up otherwise.

Sliprail learns someone's groups when they sign in. If they leave a group, that takes effect at their next sign-in, which is after 8 hours at the latest. If that is too late, sign them out under **Users** and end any open session. Each change of groups is in the audit log.

Entra ID sends no groups at all for someone who is in more than 200. Use app roles, or set the `groups` claim to include only the groups assigned to the application. Sliprail then marks the change in the audit log with `groups_left_out`.

## Optional extras

### Tell approvers about requests

Without this, approvers see a request only when they open Sliprail. Use email, chat, or both. An admin can send a test from the **Audit log** page.

**Email** goes through your own mail relay:

```env
SLIPRAIL_SMTP_ADDR=mail.example.com.au:587
SLIPRAIL_SMTP_FROM=sliprail@example.com.au
SLIPRAIL_SMTP_USERNAME=<if the relay needs one>
SLIPRAIL_SMTP_PASSWORD=<if the relay needs one>
```

Approvers and admins hear about requests and emergency access. The person who asked hears when it is approved, denied, or ended early. Sliprail uses STARTTLS, and sends nothing if the relay does not offer it. Set `SLIPRAIL_SMTP_SECURITY=tls` for port 465, or `off` for a relay on a trusted network that needs no password. If an email still fails after about 20 minutes, it is logged as `notify.email_failed`.

Approvers hear once more if a request is still waiting after 30 minutes or when its start time comes, or if nobody has reviewed emergency access after 4 hours. So a request is not forgotten if the first email got lost.

**Teams, Slack, or your own webhook** also gets security alerts, such as a blocked command or a killed session:

```env
SLIPRAIL_WEBHOOK_URL=<address>
SLIPRAIL_WEBHOOK_FORMAT=teams
```

The format can be `teams`, `slack`, or `json`. With `SLIPRAIL_WEBHOOK_SECRET`, each message carries an HMAC-SHA256 signature in `X-Sliprail-Signature`. If the address cannot be reached, Sliprail tries again for about 20 minutes. Each alert that does not get through is logged as `notify.webhook_failed`, also when Sliprail stops while alerts are waiting. To choose what is sent, list actions in `SLIPRAIL_WEBHOOK_EVENTS`, such as `access.*,session.killed`.

### Send the audit log to a SIEM

Sliprail can send each event within a few seconds:

```env
SLIPRAIL_AUDIT_SINK_URL=https://siem.example.com.au/ingest/sliprail
SLIPRAIL_AUDIT_SINK_TOKEN=<token>
SLIPRAIL_AUDIT_SINK_FORMAT=jsonl
```

The format can be `jsonl` or `cef`. A new SIEM first gets the whole audit log. If it cannot be reached, Sliprail tries again about every 30 seconds, and goes on where it stopped, also after a restart. The SIEM can then get an event twice. Both have the same ID (`EventId` in `jsonl`, `externalId` in `cef`).

If the SIEM refuses some events but takes others, Sliprail leaves those out and logs `audit.siem_refused` with their numbers. If the audit log no longer has an event that the SIEM already has, Sliprail logs `audit.history_changed`, which is critical, and sends the whole log again so that you can compare the two.

Set `SLIPRAIL_AUDIT_SINK_REQUIRED=true` to stop new sessions while the SIEM does not take events. After a restart, sessions can start once the SIEM has taken something, or if nothing was waiting. **Audit log** > **SIEM and alerts** shows how many events are waiting.

If someone is refused again and again, for example while guessing passwords, Sliprail logs the first attempt at once and the others together once a minute. That event has their number (`count`) and the accounts or addresses that were tried, so add up `count` in rules that look for this.

If your SIEM collects events itself, create a token under **Users** > **API tokens** that can read the audit log (`audit:read`). Tokens can only read, and stop working if the account that created them is disabled or suspended.

[`deploy/sentinel`](../deploy/sentinel/SliprailAudit_CL.kql) has detection rules for Microsoft Sentinel. [`deploy/wedgetail`](../deploy/wedgetail/README.md) covers Wedgetail.

### Use Keyring or Azure Key Vault

Sliprail can fetch a credential from Azure Key Vault when a session starts, so that it is never stored in Sliprail.

1. Give an Entra application the **Key Vault Secrets User** role on the vault that holds privileged credentials, and on nothing else.
2. Add these settings:

```env
SLIPRAIL_AZURE_TENANT_ID=<tenant-id>
SLIPRAIL_AZURE_CLIENT_ID=<client-id>
SLIPRAIL_AZURE_CLIENT_SECRET=<client-secret>
SLIPRAIL_KEYRING_VAULT_URL=https://<your-vault>.vault.azure.net
```

3. Add each credential under **Credentials**. Under **Where the secret is kept**, choose **Keyring** for secrets that it manages, or **Azure Key Vault** for others.

### Replace SSH keys with short-lived certificates

Sliprail can sign a certificate for each session, so that no password or key is stored for the target.

1. Under **Credentials** > **SSH certificates**, select **Turn on SSH certificates**, then **Copy setup script**.
2. Run the script on each target. It ends with `Done. This host trusts Sliprail.` if it worked. To do it by hand, save the public key as `/etc/ssh/sliprail_ca.pub`, add `TrustedUserCAKeys /etc/ssh/sliprail_ca.pub` to the top of `/etc/ssh/sshd_config`, and reload `sshd`.
3. Edit the target in Sliprail, turn on **Use SSH certificates**, and enter the username on the host.

A certificate expires with the access it was made for, and Sliprail closes the session at that time. You only need more than that if targets must refuse a certificate even when it does not come through Sliprail. Then each target needs a revocation list.

Set it up once on each target, in this order. While `RevokedKeys` names a file that does not exist, `sshd` refuses every sign-in with a key, for everyone, and `sshd -t` does not warn about it.

```sh
sudo ssh-keygen -k -f /etc/ssh/sliprail.krl    # an empty list, before anything else
sudo sed -i '1i RevokedKeys /etc/ssh/sliprail.krl' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh      # or sshd, on systems other than Debian and Ubuntu
```

Before you close your own connection, check that you can still open another one.

**Hosts in FIPS mode** do not accept Ed25519 keys. When you turn on SSH certificates, select **Some of my hosts are in FIPS mode**. Sliprail then uses an ECDSA key, which other hosts accept too. If certificates are on already, select **Replace signing key** and the same option, and run the new setup script on every host. The keys that Sliprail creates under **Credentials** are Ed25519 as well, so for such a host, add an ECDSA key of your own instead.

To revoke a certificate, select **Revoke** beside it under **Credentials** > **SSH certificates**, or use the CLI. Then update the list on each target:

```sh
sliprail cli revoke-cert --serial <number>
sliprail cli krl --out sliprail-krl.spec
# on the target
sudo ssh-keygen -k -f /etc/ssh/sliprail.krl -s /etc/ssh/sliprail_ca.pub sliprail-krl.spec
```

### Other connections

- [Kubernetes access](kubernetes.md)
- [Remote desktop](rdp-gateway.md)
- [Native SSH and copying files](sessions.md#use-your-own-ssh-client)
