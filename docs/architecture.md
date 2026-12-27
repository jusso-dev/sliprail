# Architecture

Sliprail is one Go program. It serves the web console and API, checks who may connect, opens the connection to the target itself, and records it. It stores everything in a SQLite database and a folder of recordings.

This guide is for people who assess or extend it. To install it, see [Deploy Sliprail](deployment.md).

```text
 Browser, ssh, scp, kubectl
          |
          |  HTTPS through your reverse proxy, or SSH on port 22222
          v
 +------------------------------------------------------------+
 | Sliprail                                                   |
 |                                                            |
 |  Sign-in and roles     Requests and approvals    Expiry    |
 |  Credential broker     SSH, RDP, kubectl relay   Kill      |
 |  Command rules         Recorder                  switch    |
 |  Audit log             Evidence reports                    |
 +------+----------------------+----------------------+-------+
        |                      |                      |
        v                      v                      v
 Local vault, Keyring,   Servers, desktops,     SIEM, email,
 or Azure Key Vault      and clusters           Teams or Slack
```

## What it connects to

Sliprail has no telemetry or update check. It opens only the connections you set up:

| To | When | Protected by |
| --- | --- | --- |
| Targets | Someone starts a session or an admin tests a target | SSH with a pinned host key, or TLS to a cluster |
| Microsoft Entra ID | Someone signs in | TLS |
| Azure Key Vault | A session needs a credential kept there | TLS, and only to `*.vault.azure.net` or the vault you name |
| Your SIEM, webhook, and mail relay | Something happens that they should know about | TLS if the address starts with `https`. Email needs STARTTLS or TLS unless you turn that off |
| `guacd` | Someone opens a remote desktop in the browser | Nothing. Run it on the same host or a private network |

It listens on port 8080 for the reverse proxy, and on port 22222 for SSH clients if you turn that on.

## Where data lives

| Data | Where | Protection |
| --- | --- | --- |
| Stored credentials, the SSH certificate authority key, and MFA secrets | Database | AES-256-GCM with the vault key. Each is tied to its own record, so it cannot be swapped with another |
| Passwords of local accounts | Database | Argon2id |
| Session cookies and API tokens | Database | Only a SHA-256 of each is kept |
| Audit log | Database | Each entry includes the hash of the one before it, and a signature if you set an audit key |
| Recordings | Files | AES-256-GCM. Each has a key of its own in the database, which is encrypted with the vault key. Remote desktop recordings are encrypted when the session ends, because guacd writes them. The SHA-256 in the audit log is that of the readable recording |
| The command list, requests, and notes | Database | Readable only by the Sliprail account. **Not encrypted by Sliprail**, so use an encrypted disk |
| Vault key and audit key | Your secret store, passed in as settings | Yours to protect |

## How a session works

1. An operator asks for access to a target, for a limited time and with a reason. Someone else approves it. Nobody can approve their own request, unless `SLIPRAIL_ALLOW_SELF_APPROVAL` is turned on for testing.
2. When the operator connects, Sliprail checks the approval again, along with the target's allowed networks, people, and hours, and whether access is frozen.
3. Sliprail opens the connection to the target and signs in. The credential is held in memory only for that moment. It never goes to the operator.
4. Everything passes through Sliprail, which records it and checks commands against the rules before they run. Approvers and auditors can watch live.
5. The session ends when the time runs out, someone ends it, or it breaks a rule. Sliprail closes the connection to the target first, then seals the recording.

If the server stops suddenly, it seals the interrupted recordings when it starts again and marks those sessions as recovered.

## What if something is compromised?

| If someone gets | They can | They cannot |
| --- | --- | --- |
| An operator's account | Ask for access, and use what is already approved for it | Approve requests, see a credential, or change logs. With MFA, a password alone is not enough |
| An approver's account | Approve other people's requests, except for targets that [name other approvers](deployment.md#7-choose-who-asks-and-who-approves), and end sessions | Approve their own requests, or connect to a target that nobody else approved for them |
| An administrator's account | Change targets, rules, and accounts. That is enough to approve their own access through a second account. By pointing a target at a server they control, they can also capture a stored password or cluster token that is [not limited to certain hosts](deployment.md#6-connect-the-first-target) | Read a credential back, or change the audit log. Each change to a target is logged with the old and new values, and each use of a credential with the host that it went to. Changing a target also ends the access that was approved for it |
| A copy of the database or a backup | Read requests, commands, and audit entries | Open the stored credentials without the vault key |
| Write access to the database | Change data | Rebuild a signed audit log without the audit key |
| Full control of the server | Everything Sliprail can do, including using its credentials | Change what your SIEM and your saved checkpoints already hold |
| A target | See what is done on that target | Reach other targets through Sliprail, or learn the operator's own password |

The Sliprail server deserves the same care as a domain controller. Limit who can sign in to it, send its audit log to a SIEM, and keep [checkpoints](operations.md#regular-jobs) somewhere else.

## What it does not protect against

- **A way around it.** Sliprail controls only connections that go through it. Block direct access to targets.
- **A determined operator with a shell.** Command rules catch mistakes and obvious misuse. See [Command rules](sessions.md#command-rules).
- **What happens on the target afterwards.** Someone could leave a job running or add an account. The recording shows it, but Sliprail does not undo it.
- **People who act together.** An operator and an approver can agree to misuse access. Two approvers for critical targets make that harder.

## Security details

### Sign-in

- Entra ID uses the authorisation code flow with PKCE, `state`, and `nonce`. An account is tied to the person's permanent Entra identifier and tenant, so a changed email address does not create or take over an account.
- Local accounts need at least 15 characters and support TOTP. A code works once. Five failures lock the account for 15 minutes.
- Cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` with HTTPS. Requests that change anything must come from the console's own address.
- API tokens can only read, and only within their scopes. They stop working if the account that created them is turned off, suspended, or loses its role, or gets a new password from an administrator. Sliprail learns about a change at your identity provider only when the person signs in, so turn off the account in Sliprail when someone leaves.

### Credentials

- No API response contains a stored password, private key, or token.
- A credential can be limited to certain hosts. The list is encrypted together with the secret, so changing it needs the secret again. The limit is weaker for Keyring and Key Vault credentials, because anyone who can add credentials can add the same reference again without it.
- Sliprail can create an SSH key pair itself and show only the public key.
- With the built-in SSH certificate authority, each session gets its own certificate. It expires with the approval, and allows a terminal but not port or agent forwarding.
- For Kubernetes, Sliprail impersonates the operator, so the cluster's own permissions and audit log apply to that person.

### Audit log

- Entries are numbered without gaps. Each holds the SHA-256 of its content and of the entry before it.
- With an audit key, each entry is also signed with HMAC-SHA256.
- `sliprail verify-audit`, `verify-archive`, `verify-bundle`, and `verify-checkpoint` check evidence without a running server.

### Risk tiers

Targets are Tier 0 (identity and control systems), Tier 1 (management), or Tier 2 (workloads), as in Microsoft's enterprise access model. Tier 0 targets always need approval, for 120 minutes at most. In production they also need a ticket number, unless an administrator turns that off.

## With related products

Sliprail works on its own. It can also use:

- **Keyring**, to fetch SSH keys, logins, and API keys that it manages in Azure Key Vault
- **BlakTail**, to reach targets over a private network, so that they need no public address

[Microsoft Sentinel](../deploy/sentinel/SliprailAudit_CL.kql) and [Wedgetail](../deploy/wedgetail/README.md) have ready-made detection content.

## Find your way around the code

| Package | What it does |
| --- | --- |
| `cmd/sliprail` | The server, the command line, and the offline checks |
| `internal/api`, `internal/webui`, `web` | API and web console |
| `internal/auth` | Sign-in, roles, tokens, and access reviews |
| `internal/pam` | Targets, requests, approvals, sessions, and command rules |
| `internal/broker`, `internal/vault` | Credentials and encryption |
| `internal/sshproxy` | SSH, file copying, recording, and the kill switch |
| `internal/rdp`, `internal/k8sproxy` | Remote desktop and Kubernetes |
| `internal/audit`, `internal/compliance` | Audit log and evidence reports |
| `internal/notify` | Email and webhooks |
| `internal/store` | Database and migrations |

The [API reference](openapi.yaml) describes every endpoint.
