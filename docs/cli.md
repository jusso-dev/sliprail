# Command Line

The `sliprail` binary is the server, the operator's client, and the offline verification tool.

- `sliprail cli ...` talks to a running server as a signed-in person.
- Every other command works directly on a database or an exported file.

Add `--help` to any command for its options. Most accept `--json`. Turn on tab completion with `source <(sliprail cli completion zsh)`, or `bash`.

Exit codes: `0` success, `1` failure or a failed check, `2` incorrect options, `3` a command rule matched (`policy-test --fail-on-match`).

## Sign in

```sh
sliprail cli login --server https://pam.example.com.au --email you@example.com.au
sliprail cli whoami
sliprail cli logout
```

The password comes from `SLIPRAIL_CLI_PASSWORD`, or another variable named with `--password-env`. Add `--totp 123456` if your account uses MFA. The CLI signs out after 15 minutes without use.

Scheduled jobs can use an API token instead, which can read but not change anything. Create one with the scopes the job needs, then set these for the job:

```sh
export SLIPRAIL_CLI_SERVER=https://pam.example.com.au
export SLIPRAIL_CLI_TOKEN="$(cat /etc/sliprail/job.token)"
sliprail cli checkpoint --out checkpoint.json   # needs audit:read
```

## Get access

```sh
sliprail cli targets --protocol ssh --env production
sliprail cli request --target syd-prod-bastion-01 --duration 15 --ticket CHG-2026-0412 --reason "Restart sshd" --wait
sliprail cli ssh --grant <request-id>
sliprail cli scp --grant <request-id> report.csv :/srv/reports/
sliprail cli sftp --grant <request-id>
sliprail cli kubeconfig --grant <request-id> --out ./web.yaml
sliprail cli break-glass --target syd-prod-bastion-01 --ticket INC-2026-1029 --reason "Production DNS outage"
```

`ssh`, `scp`, and `sftp` use your computer's OpenSSH. The CLI gets the server's SSH key over HTTPS and accepts no other, so there is no key to confirm and your `known_hosts` file is not changed.

`scp` and `sftp` work when the target allows files to be copied. Start a path on the host with a colon. Add `-r` to copy a folder.

## Approve and control access

```sh
sliprail cli requests --status pending
sliprail cli approve --id <request-id> --note "Checked against the change record"
sliprail cli deny --id <request-id> --note "Outside the change window"
sliprail cli extend --id <request-id> --add-minutes 15 --note "Rollback still running"
sliprail cli revoke --id <request-id>
sliprail cli sessions --active
sliprail cli sessions --search syd-prod --limit 500
sliprail cli kill --session <session-id> --reason "Unexpected data export"
sliprail cli freeze enable --reason "Containing INC-2026-1029" --kill-sessions
sliprail cli freeze lift --reason "Contained and confirmed by the SOC"
```

## Manage accounts

```sh
sliprail cli users --no-mfa
sliprail cli unlock --user you@example.com.au
sliprail cli access-review --due
sliprail cli revalidate --user you@example.com.au --note "Still on the on-call roster"
sliprail cli token-create --name sentinel --scopes audit:read --days 90 --out ./sentinel.token
sliprail cli tokens --active
sliprail cli token-revoke --id sentinel
```

## Manage targets and command rules

Exports never contain secrets, so you can keep them in Git. Imports apply completely or not at all. Preview one with `--dry-run`.

```sh
sliprail cli targets-export --out targets.json
sliprail cli targets-import --file targets.json --dry-run
sliprail cli target-maintenance --target syd-prod-bastion-01 --pause --reason "Kernel patching"
sliprail cli health-check
sliprail cli policies-export --out policies.json
sliprail cli policies-import --file policies.json --dry-run
sliprail cli policy-test --cmd "cat /etc/shadow" --tier 0 --fail-on-match
sliprail cli credentials --stale
sliprail cli ssh-ca --out sliprail_ca.pub
sliprail cli krl --out sliprail-krl.spec
sliprail cli revoke-cert --serial 42 --reason "Laptop reported stolen"
```

## Export evidence

```sh
sliprail cli compliance --days 30 --framework asd-essentials --format html --out evidence.html
sliprail cli posture --strict
sliprail cli evidence --session <session-id> --out evidence.zip
sliprail cli transcript --session <session-id> --out transcript.txt
sliprail cli commands --session <session-id> --flagged
sliprail cli audit --severity critical --limit 25
sliprail cli audit-export --format cef --since 2026-10-01 --out audit.cef
sliprail cli archive --since 2026-10-01 --until 2026-12-31 --out audit-q4.zip
sliprail cli checkpoint --out checkpoint.json
sliprail cli verify-recordings
sliprail cli requests-export --out requests.csv
sliprail cli sessions-export --out sessions.csv
```

`compliance` and `audit-export` take the format from the name of the file if you leave out `--format`. A name such as `evidence.html`, `evidence.csv` or `audit.cef` is enough.

## Check evidence offline

These need no running server, so an auditor can use them independently. Set `SLIPRAIL_AUDIT_HMAC_KEY` if the ledger is signed.

```sh
sliprail verify-audit --db ./data/sliprail.db      # or --file ./audit.jsonl
sliprail verify-archive --file ./audit-q4.zip
sliprail verify-bundle --file ./evidence.zip
sliprail verify-checkpoint --checkpoint ./checkpoint.json --db ./data/sliprail.db
sliprail transcript --file ./session.cast --out transcript.txt      # a recording that you downloaded
```

Check a file exactly as it was downloaded. If another program has written it again, such as `jq` or a SIEM, these commands refuse it, because each line has to be the one that Sliprail wrote.

A recording that you downloaded from the console is not encrypted. Those in the server's own folder are, so `transcript` needs the database and the vault key for them. The key comes from `SLIPRAIL_VAULT_KEY`, or from a file:

```sh
sliprail transcript --file ./data/recordings/<session-id>.cast --db ./data/sliprail.db --vault-key-file ./data/vault.key --out transcript.txt
```

`verify-bundle` checks the signatures of the audit events if `SLIPRAIL_AUDIT_HMAC_KEY` is set, or the variable that you name with `--hmac-key-env`. A recording over 128 MB is not in the bundle. Download it on its own, and add `--recording <file>` to check it too.

A checkpoint saved somewhere an attacker cannot reach lets you detect a ledger that has been completely rewritten or rolled back.

## Maintain the server

If systemd starts Sliprail, run these as the `sliprail` user with the server's settings. You can then leave out `--db`:

```sh
sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor --strict
```

```sh
sliprail doctor --db ./data/sliprail.db --strict
sliprail db-stats --db ./data/sliprail.db
sliprail backup --to ./backups                        # the database and the recordings
sliprail backup --out ./sliprail.db                   # only the database
sliprail restore-check --db ./sliprail.db --recordings-dir ./data/recordings --vault-key-file ./data/vault.key --require-vault-key
sliprail prune-recordings --db ./data/sliprail.db --older-than-days 90 --dry-run
sliprail rotate-vault-key --db ./data/sliprail.db   # from SLIPRAIL_VAULT_KEY to SLIPRAIL_NEW_VAULT_KEY
sliprail encrypt-recordings --db ./data/sliprail.db --vault-key-file ./data/vault.key   # those from earlier versions
```

If nobody can sign in as an administrator, run this on the server itself:

```sh
SLIPRAIL_RECOVERY_PASSWORD='<new password>' sliprail recover-admin --db ./data/sliprail.db --email you@example.com.au
```

It enables the account, makes it an administrator, and records a critical audit event. It also ends that person's sign-ins and revokes the API tokens they created. For a local account it also sets the password. Add `--reset-mfa` if the authenticator is lost. If your server only accepts identity provider sign-ins, recover the account that person already uses, and check that their group still grants the administrator role.

Set `SLIPRAIL_AUDIT_HMAC_KEY` for `recover-admin`, `rotate-vault-key`, and `prune-recordings` if the ledger is signed. Stop the server before rotating the vault key. [Run Sliprail](operations.md) has the steps for backups and changing the key.
