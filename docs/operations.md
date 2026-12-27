# Run Sliprail

The commands here need the settings of the server, such as the path of the database and the audit key.

**With systemd**, run each command as the `sliprail` user, and put `--env-file` before it:

```sh
sudo -u sliprail sliprail --env-file /etc/sliprail/sliprail.env backup --out /backup/sliprail.db
```

**With Docker Compose**, the container already has the settings:

```sh
docker compose exec sliprail sliprail backup --overwrite --out /data/backup/sliprail.db
```

The examples below leave that first part out. The [command line guide](cli.md) lists every command.

## Back up

Back up these:

| What | How |
| --- | --- |
| The database | `sliprail backup --out /backup/sliprail-$(date +%F).db` |
| The recordings | Copy `/var/lib/sliprail/recordings`, or `/data/recordings` in the container, once before the database and once after it. They are encrypted, and only the database and the vault key together open them |
| The vault key and audit key | Once, to somewhere other than the backups |
| The SSH host key | Copy `bastion_host_ed25519` from the same folder as the database, once. Without it, the SSH clients of your people warn that the server has changed |

`sliprail backup` works while the server is running, and checks the audit log in the copy. Do not copy the database file itself while the server is running, because the copy can be incomplete. The `sliprail` user must be able to write to the backup folder.

With Docker Compose, copy the backup and the recordings out of the container, and then off the server:

```sh
mkdir -p backup/recordings
docker compose cp sliprail:/data/recordings/. ./backup/recordings
docker compose exec sliprail sliprail backup --overwrite --out /data/backup/sliprail.db
docker compose cp sliprail:/data/backup/. ./backup
docker compose cp sliprail:/data/recordings/. ./backup/recordings
```

The recordings are copied twice on purpose. A recording can be encrypted while the backup runs, and then only the copy from before the database fits to it.

Check that a backup can really be restored, for example each month:

```sh
sliprail restore-check --db /backup/sliprail-2026-12-26.db --recordings-dir /backup/recordings --require-vault-key
```

This checks the database, opens every stored credential with the vault key, and compares each recording with its SHA-256. It changes nothing.

### Restore

Sliprail does not start with the wrong vault key or audit key, so first make sure that you have the ones from the time of the backup.

With systemd:

```sh
sudo systemctl stop sliprail
sudo rm -f /var/lib/sliprail/sliprail.db-wal /var/lib/sliprail/sliprail.db-shm
sudo install -o sliprail -g sliprail -m 0600 /backup/sliprail-2026-12-26.db /var/lib/sliprail/sliprail.db
sudo cp -R /backup/recordings/. /var/lib/sliprail/recordings/
sudo chown -R sliprail:sliprail /var/lib/sliprail/recordings
sudo systemctl start sliprail
```

With Docker Compose, from the folder that has `backup`:

```sh
docker compose stop sliprail
docker compose run --rm -T --entrypoint sh sliprail \
  -c 'rm -f /data/sliprail.db-wal /data/sliprail.db-shm && cat > /data/sliprail.db' < backup/sliprail.db
tar -C backup/recordings -cf - . | docker compose run --rm -T --entrypoint tar sliprail -C /data/recordings -xf -
docker compose start sliprail
```

Then run `sliprail doctor`.

## Upgrade

1. Take a backup.
2. Replace the program, or run `git pull && docker compose up --build -d`.
3. Check the server log.
4. If `sliprail doctor` says that earlier recordings are not encrypted, run `sliprail encrypt-recordings`. The server can keep running.

The database is updated when the new version starts, so an earlier version cannot use it any more. To go back, [restore the backup](#restore) with the earlier version. What happened since then is lost, also from the audit log. Stopping the server ends open sessions and seals their recordings, so tell people first.

## Review who has access

Sliprail suspends an account after 45 days without a sign-in (`SLIPRAIL_ACCESS_INACTIVITY_DAYS`, ISM-1648), or 365 days without a review (`SLIPRAIL_ACCESS_REVALIDATION_DAYS`, ISM-1647). Suspension ends that person's sign-ins, access, and open sessions.

- Review accounts under **Users** > **Access review**, or with `sliprail cli access-review --due`.
- Administrators cannot review themselves, so keep at least two. The last active administrator is never suspended.
- When someone leaves, select **Turn off** under **Users**. Do this even if you use an identity provider, because Sliprail learns of a change there only when the person signs in. A later review can restore an account that was only suspended.
- An API token stops working when its creator is suspended. Create tokens from an account that is used regularly.

If nobody can sign in as an administrator, run [`sliprail recover-admin`](cli.md#maintain-the-server) on the server.

## Respond to an incident

- **End one session:** select **End session** under **Sessions**, or run `sliprail cli kill`.
- **End one person's access:** revoke the request, or disable the account to end everything they have.
- **Stop everything:** freeze access from the **Overview** page, or run `sliprail cli freeze enable --reason "<reason>" --kill-sessions`. Nobody can start a session until an administrator lifts the freeze.
- **Collect evidence:** open the recording and select **Evidence bundle**. Its `README.txt` says who had access, why, and who allowed it. An investigator can check the bundle without access to your server, with `sliprail verify-bundle --file <bundle>`. That compares every file, also the README and the transcript, with the audit event that your server wrote when it made the bundle. To show that those events come from your server, run the check yourself with the signing key (`SLIPRAIL_AUDIT_HMAC_KEY`), or give them a copy of the events from your SIEM. Do not hand out the key, because whoever has it can also sign events.

## Monitor

| Address | Use |
| --- | --- |
| `/healthz` | The server is running |
| `/readyz` | The database answers |
| `/healthz/audit` | The audit log is intact and the SIEM is getting events. Returns 503 if not |
| `/metrics` | Prometheus metrics |

Set `SLIPRAIL_METRICS_TOKEN` and give it to Prometheus:

```yaml
scrape_configs:
  - job_name: sliprail
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/sliprail_metrics_token
    static_configs:
      - targets: ['pam.example.com.au']
```

[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml) has alerts for a damaged audit log, a freeze, break-glass access that nobody has reviewed, requests that wait too long, and old credentials.

The supplied proxy settings allow `/metrics` only from private networks.

## Regular jobs

Run these from a scheduler, and raise an alert if one exits with an error.

| Job | Command | How often |
| --- | --- | --- |
| Save proof of the audit log | `sliprail cli checkpoint --out <file>` | Hourly |
| Check the configuration, including old credentials and overdue reviews | `sliprail cli posture --strict` | Daily |
| Back up | See [Back up](#back-up) | Daily |
| Check the backup and every recording | `sliprail restore-check`, as above | Weekly |
| Delete old recordings | `sliprail prune-recordings --older-than-days 365` | Monthly |

Commands that start with `sliprail cli` can use an [API token](cli.md#sign-in). `checkpoint` needs the `audit:read` scope, and `posture` needs `compliance:read`.

An administrator should also run `sliprail cli health-check` now and then. It connects to every SSH target and reports any that do not answer, or whose host key has changed.

**Checkpoints** matter if someone gains full control of the server, because they could replace the whole audit log. Keep checkpoints where that person could not change them, such as S3 Object Lock or Azure immutable blob storage. Compare one with the log at any time:

```sh
sliprail verify-checkpoint --checkpoint <file> --db /var/lib/sliprail/sliprail.db   # /data/sliprail.db in the container
```

**Deleting recordings** cannot be undone. Choose the number of days from your own retention rules, and add `--dry-run` first to see what would go. The audit log keeps each recording's SHA-256 and shows when it was deleted.

## Change the vault key

1. Take a backup, and stop Sliprail.
2. Create a new key with `openssl rand -base64 32`, and add it to the settings as `SLIPRAIL_NEW_VAULT_KEY`.
3. Run `sliprail rotate-vault-key`. With Docker Compose, use a new container: `docker compose run --rm sliprail rotate-vault-key`.
4. In the settings, set `SLIPRAIL_VAULT_KEY` to the new key, and delete `SLIPRAIL_NEW_VAULT_KEY`.
5. Start Sliprail.

It changes every credential and the key of every recording, or nothing. The recordings themselves stay the same. Keep the old key for as long as you keep backups that need it.

## Keep targets and rules in Git

Targets and command rules can be exported, reviewed as a change, and imported. Exports never contain secrets.

```sh
sliprail cli targets-export --out targets.json
sliprail cli targets-import --file targets.json --dry-run
sliprail cli policies-export --out policies.json
sliprail cli policies-import --file policies.json --dry-run
```

`--dry-run` shows the old and the new value of each setting that would change, and how much access would end because it [has to be approved again](sessions.md#when-a-target-changes). An import applies completely or not at all.

Leaving out most settings of a target resets them. For example, without `credential_id` the target loses its credential, and without `allowed_principals` everyone can ask for it. So start from an export, and look at the preview.

## Check what is inside Sliprail

`sliprail licences` lists the software and fonts that are built into the program, with their versions and licences. In the console, select the version number at the bottom left.

Security scanners such as Trivy, Grype, and Syft can read the program file too. For example, this writes a list of its Go components in the CycloneDX format:

```sh
syft ./sliprail --output cyclonedx-json=sliprail-sbom.json
```

If you build Sliprail yourself, `make check-deps` looks for known vulnerabilities in everything that goes into it, including the web console.

## Settings you may want to change

| Setting | Default | What it does |
| --- | --- | --- |
| `SLIPRAIL_TIME_ZONE` | `Australia/Sydney` | The zone for every date in the console, reports, and daily charts. Exports and the API use UTC |
| `SLIPRAIL_CONSOLE_IDLE_TIMEOUT` | `15m` | Signs people out of the console and command line when they are inactive (ISM-0428) |
| `SLIPRAIL_SSH_IDLE_TIMEOUT` | `15m` | Ends a session with no typing. A target can have a shorter limit |
| `SLIPRAIL_PENDING_REQUEST_TTL` | `24h` | Closes a request that nobody has decided |
| `SLIPRAIL_TICKET_PATTERN` | none | The form a ticket number must have, such as `^(CHG\|INC)-[0-9]+$` |
| `SLIPRAIL_COMPLIANCE_FRAMEWORK` | `essential-eight` | The framework of the evidence report, or `asd-essentials`. See [Compliance evidence](compliance.md) |
| `SLIPRAIL_SESSION_BANNER` | a standard notice | What people see before a session starts (ISM-0408) |
| `SLIPRAIL_MAX_CONCURRENT_SESSIONS` | `50` | Sessions at once for everyone |
| `SLIPRAIL_MAX_USER_SESSIONS` | `5` | Sessions at once for each person |
| `SLIPRAIL_MAX_RECORDING_BYTES` | 64 MB | Ends a session when its recording reaches this size |
| `SLIPRAIL_ENCRYPT_RECORDINGS` | `true` | Encrypts new recordings, so that only the vault key opens them |

[`.env.example`](../.env.example) lists them all.
