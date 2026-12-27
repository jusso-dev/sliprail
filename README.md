# Sliprail

![A recorded session played back in the Sliprail console. The commands are listed beside it, and one that raised an alert is marked.](docs/images/sliprail.png)

Sliprail is a self-hosted privileged access manager. People request access to a server for a limited time, someone else approves it, and Sliprail connects them without ever showing them the password or key. Every session is recorded.

It runs as one Go binary with a SQLite database, on infrastructure you choose. It has no telemetry, so credentials, recordings, and audit logs stay in your own Australian tenancy.

## What it does

- **Time-limited access.** Requests need a reason, and can need a ticket number and one or two approvers. Access ends by itself. Nobody can approve their own request.
- **SSH, RDP, and Kubernetes.** Use SSH in the browser or your own SSH client, copy files with `scp` if the target allows it, RDP in the browser, and your own `kubectl`. Cloud CLI targets get a signed ticket that your own tooling checks.
- **Hidden credentials.** Secrets sit in an encrypted local vault, Keyring, or Azure Key Vault. SSH targets can use certificates that last for one session, so there is no stored key at all.
- **Recording and control.** Play back or search SSH sessions and shells opened with `kubectl exec`, watch an open one, and end it at once. Command rules can raise an alert or stop a session before a command runs.
- **Emergency access.** It starts at once, lasts up to 15 minutes, and must be reviewed by someone else afterwards. An emergency freeze pauses new access and can end every live session.
- **Evidence.** The audit log shows if anyone has altered it, and can be sent to Microsoft Sentinel, Wedgetail, or another SIEM. The evidence report quotes each ISM requirement beside its evidence, for the Essential Eight or ASD Essentials, and lists what Sliprail cannot show.
- **Access reviews.** Accounts are suspended after 45 days without a sign-in, or 12 months without review.

## Try it

You need Docker Compose 2.24 or later.

```sh
cp .env.example .env
docker compose up --build
```

Open <http://localhost:8080>. Demo mode adds four people, five targets, and a real SSH server to connect to. Each person signs in with one click.

1. As **Alice**, open **Targets** and request access to `syd-prod-bastion-01`. Enter any ticket number and a reason.
2. Switch to **Bob** at the top of the page, open **Requests**, and approve it.
3. Switch back to Alice, select **Open terminal**, and run a few commands.
4. As Bob, end the session from **Sessions**, or let Alice finish.
5. As **Dave**, play back the recording, check the audit log for tampering, and open the evidence report under **Compliance**.

Demo accounts share a published password. Set `SLIPRAIL_DEMO_MODE=false` before real use, and follow the [deployment guide](docs/deployment.md).

### Without Docker

You need Go 1.27, Node.js 22, and pnpm.

```sh
make build
SLIPRAIL_DEMO_MODE=true ./bin/sliprail serve --embedded-demo-sshd
```

## Documentation

| Guide | Read it to |
| --- | --- |
| [Deploy Sliprail](docs/deployment.md) | Install it, set up sign-in, and connect the first target |
| [Run Sliprail](docs/operations.md) | Back up, upgrade, monitor, review access, and respond to an incident |
| [Sessions and recordings](docs/sessions.md) | See what is recorded, copy files, and write command rules |
| [Command line](docs/cli.md) | Request and approve access, export evidence, and maintain the server |
| [Kubernetes access](docs/kubernetes.md) | Connect a cluster and see what is recorded or blocked |
| [Remote desktop](docs/rdp-gateway.md) | Open Windows desktops in the browser |
| [Compliance evidence](docs/compliance.md) | Report for the Essential Eight, ASD Essentials, and the ISM, and see what the report does not cover |
| [Architecture](docs/architecture.md) | Understand the components and trust boundaries |
| [API reference](docs/openapi.yaml) | Automate Sliprail (OpenAPI 3.1) |
| [Microsoft Sentinel](deploy/sentinel/SliprailAudit_CL.kql) and [Wedgetail](deploy/wedgetail/README.md) | Detect and investigate events in your SIEM |

## Development

```sh
make vet test-go                          # server, including real SSH and kubectl tests
cd web && pnpm typecheck && pnpm test     # web console
make test-browser                         # the console in Chrome (or BROWSER=firefox or webkit), with automatic WCAG 2.2 AA checks
./scripts/e2e-compose-smoke.sh            # full stack in Docker
```

To run the end-to-end suite against a server you already started, set `SLIPRAIL_E2E_URL`:

```sh
SLIPRAIL_E2E_URL=http://127.0.0.1:8080 go test ./cmd/sliprail -run TestLiveDockerComposeStackE2E
```

Fuzz targets cover the command parser, RDP protocol, audit formats, vault, and address handling. List them with `grep -rn 'func Fuzz' internal`.
