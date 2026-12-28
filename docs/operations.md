# Run Sliprail

The commands here need the settings of the server, such as the path of the database and the audit key.

**With systemd**, run each command as the `sliprail` user, and put `--env-file` before it:

```sh
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor
```

**With Docker Compose**, the container already has the settings:

```sh
docker compose exec sliprail sliprail doctor
```

The examples below leave that first part out. The [command line guide](cli.md) lists every command.

## Back up

`sliprail backup --to <folder>` copies the database and the recordings while the server is running, and checks the audit log in the copy. Each run adds a copy of the database and the recordings that are new. The folder keeps the last 14 copies of the database, or as many as `--keep` says, and every recording that one of them needs. So a recording that you delete on the server leaves the backup 14 runs later.

**With systemd**, this backs up every night at 2 am:

```sh
sudo install -d -o sliprail -g sliprail -m 0700 /var/backups/sliprail
sudo install -m 0644 deploy/systemd/sliprail-backup.service deploy/systemd/sliprail-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sliprail-backup.timer
sudo systemctl start sliprail-backup.service   # the first one now
```

If a backup fails, `systemctl --failed` lists `sliprail-backup.service`. Watch for that in your monitoring. The server checks under **Compliance** also warn if the last backup failed, or is more than two days old.

**With Docker Compose**, run this every night, for example with `cron`. It writes to the data volume first, and then copies that out of the container:

```sh
docker compose exec -T sliprail sliprail backup --to /data/backup
rm -rf backup.new
docker compose cp sliprail:/data/backup ./backup.new &&
  { [ ! -d backup ] || [ -e "backup.new/$(ls backup | grep 'Z\.db$' | tail -1)" ]; } &&
  rm -rf backup && mv backup.new backup
```

The new copy replaces the last one only if it is complete and still has the newest backup from before. So a server that lost its data does not take the backups with it.

Then copy the folder off the server with your usual backup tool. A copy on the same disk does not help if the disk is gone.

Two things are not in that folder, because it would be worth more to a thief with them. Keep each of them once, somewhere else:

- **The vault key and the audit key.** Without the vault key, nobody can open the credentials in the backup, or the recordings that are encrypted. A remote desktop recording is encrypted when the session ends, so a session that is still open during a backup is in the next one.
- **The SSH host key**, `bastion_host_ed25519`, from the folder of the database. Without it, the SSH clients of your people warn that the server has changed.

Check that a backup can really be restored, for example each month:

```sh
sliprail restore-check --db /var/backups/sliprail/<newest copy>.db --recordings-dir /var/backups/sliprail/recordings --require-vault-key
```

This checks the database, opens every stored credential with the vault key, and compares each recording with its SHA-256. It changes nothing.

### Restore

Sliprail does not start with the wrong vault key or audit key, so first make sure that you have the ones from the time of the backup.

With systemd:

```sh
sudo systemctl stop sliprail
sudo rm -f /var/lib/sliprail/sliprail.db-wal /var/lib/sliprail/sliprail.db-shm
sudo install -o sliprail -g sliprail -m 0600 "$(sudo find /var/backups/sliprail -name 'sliprail-*Z.db' | sort | tail -1)" /var/lib/sliprail/sliprail.db
sudo -u sliprail cp -Rn /var/backups/sliprail/recordings/. /var/lib/sliprail/recordings/   # a recording that is still there can be longer
sudo systemctl start sliprail
```

With Docker Compose, from the folder that has `backup`:

```sh
docker compose stop sliprail
docker compose run --rm -T --entrypoint sh sliprail \
  -c 'rm -f /data/sliprail.db-wal /data/sliprail.db-shm && cat > /data/sliprail.db' < "$(ls backup/sliprail-*Z.db | tail -1)"
tar -C backup -cf - . | docker compose run --rm -T --entrypoint sh sliprail -c 'mkdir -p /data/backup && tar -C /data/backup -xf - &&
  cd /data/backup/recordings && for f in *; do [ -e "/data/recordings/$f" ] || cp -p "$f" /data/recordings/; done'
docker compose start sliprail
```

This restores the newest copy. The names of the others have the time of each in UTC, such as `sliprail-2026-12-26T150312Z.db`.

Then run `sliprail doctor`.

## Upgrade

1. Take a backup.
2. Replace the program, or run `git pull && docker compose up --build -d`.
3. Check the server log.
4. If `sliprail doctor` says that earlier recordings are not encrypted, run `sliprail encrypt-recordings`. The server can keep running.

The database is updated when the new version starts, so an earlier version cannot use it any more. To go back, [restore the backup](#restore) with the earlier version. What happened since then is lost, also from the audit log. Stopping the server ends open sessions and seals their recordings, so tell people first. Until it is back, the console says that Sliprail does not answer. It then goes on by itself, and nobody has to sign in again.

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
| `/readyz` | The database answers, and there is space on the disk. Returns 503 if not |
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

[`deploy/prometheus/alerts.yml`](../deploy/prometheus/alerts.yml) has alerts for a damaged audit log, a freeze, break-glass access that nobody has reviewed, requests that wait too long, old credentials, and a disk that is almost full.

The supplied proxy settings allow `/metrics` only from private networks.

### If the disk is full

When less than 2 GB is left, administrators see that on every page of the console, and the server checks say so.

Sliprail does not let anyone work without a record. When it cannot write any more, open sessions end, and nobody can sign in, request access, or connect. A freeze cannot be saved either, but it still ends open sessions if you ask it to. People read that the disk of the server is full.

1. Free some space. The recordings usually take the most. Move other files away first. If that is not enough, delete old recordings with [`sliprail prune-recordings`](cli.md#maintain-the-server), as far as your retention rules allow. It needs a little space to log what it deletes.
2. Leave the server running. It then logs the sessions that ended in the meantime by itself, each with the time when that happened (`happened_at`). If it stops while the disk is still full, it marks them as failed when it starts again.
3. Check that `/readyz` answers with 200, and run `sliprail doctor`.

## Regular jobs

Run these from a scheduler, and raise an alert if one exits with an error.

| Job | Command | How often |
| --- | --- | --- |
| Save proof of the audit log | `sliprail cli checkpoint --out <file>` | Hourly |
| Check the configuration, including old credentials, overdue reviews, and the age of the last backup | `sliprail cli posture --strict` | Daily |
| Back up | See [Back up](#back-up) | Daily |
| Check the backup and every recording | `sliprail restore-check`, as above | Weekly |
| Delete old recordings | `sliprail prune-recordings --older-than-days 365` | Monthly |

Commands that start with `sliprail cli` can use an [API token](cli.md#sign-in). `checkpoint` needs the `audit:read` scope, and `posture` needs `compliance:read`.

An administrator should also run `sliprail cli health-check` now and then. It connects to every SSH and RDP target. It reports the ones that do not answer, whose host key has changed, or whose desktop certificate is wrong or ends within two weeks.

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
