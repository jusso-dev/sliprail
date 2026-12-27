# Compliance evidence

Sliprail can produce an evidence report that sets each government requirement beside what Sliprail knows about it. It covers privileged access: the Essential Eight strategy **Restrict administrative privileges**, and related controls in the Information Security Manual (ISM). You can export it as a printable report, a spreadsheet (CSV), or JSON.

## Essential Eight or ASD Essentials

The Australian Signals Directorate (ASD) published **ASD Essentials** in October 2026 to replace the Essential Eight. You can make the report under either name, and change your mind at any time, because Sliprail attaches its evidence to ISM controls. The controls, their status, and the evidence are the same in both.

| | Essential Eight | ASD Essentials |
| --- | --- | --- |
| Result | The highest maturity level at which everything Sliprail can assess is met | How many of the ISM controls that Sliprail can assess are met |
| Order | By maturity level | By control number |
| What it is not | A maturity level for your organisation | A result for ASD Essentials, or for any of its principles or actions |

ASD Essentials has no maturity levels, so a level does not carry over to it. Read ASD's guide, [Transitioning from the Essential Eight](https://www.cyber.gov.au/publication/transitioning-from-the-essential-eight), and ask your assessor or regulator which framework applies to you.

Choose the framework at the top of the **Compliance** page, or with `--framework` on the command line. This setting changes the one that people see first:

```env
SLIPRAIL_COMPLIANCE_FRAMEWORK=asd-essentials
```

### Add your own numbers

Sliprail does not number the actions of ASD Essentials for you, because ACSC's ISM release does not say which control belongs to which action. If you or your assessor have matched them, put the numbers in a CSV file. The same file works for the numbers in your risk or GRC system.

```csv
control,reference
ISM-1507,<your number>
ISM-1507,<another number for the same control>
ISM-1648,<your number>
```

```env
SLIPRAIL_COMPLIANCE_REFERENCES=/etc/sliprail/references.csv
```

Each number then appears beside its control in every report. Sliprail reads the file when it starts. If a line names a control that is not in the report, Sliprail does not start, and the log gives the line. With Docker Compose, put the file in the `/data` volume.

## What the report does and does not say

- Each row quotes the official requirement beside Sliprail's evidence, so an assessor can compare the two.
- The result covers only what Sliprail can assess. "Met up to Maturity Level 2" means that each of those requirements is met at Levels 1 and 2. It does not mean that your organisation has reached Level 2.
- Some requirements are outside Sliprail's view, such as keeping privileged accounts off the internet. The report lists them separately, with the evidence an assessor will ask for.

## Where the requirements come from

| What | Source |
| --- | --- |
| Requirement text | ACSC's [ISM release 2026.12.18](https://github.com/AustralianCyberSecurityCentre/ism-oscal/releases/tag/v2026.12.18) |
| Maturity levels | ACSC's [ISM release 2026.09.4](https://github.com/AustralianCyberSecurityCentre/ism-oscal/releases/tag/v2026.09.4), the last to list them. They follow the November 2023 maturity model. |

All 29 levels in this guide were checked against that release on 26 December 2026, and a test compares them on every build. To check one yourself, look for the control in the release's `ISM_E8_ML1`, `ISM_E8_ML2`, and `ISM_E8_ML3` files. The lowest level that lists it is the level shown here.

## Essential Eight requirements Sliprail assesses

| Level | Control | How Sliprail supports it | What stops it being met |
| --- | --- | --- | --- |
| 1 | ISM-1507: check requests for access | Every request needs a reason and an approver. Nobody can approve their own request. | A target that skips approval, or self-approval turned on |
| 2 | ISM-1647: confirm access every 12 months | An account is suspended if no administrator has confirmed in time that it is still needed. | A limit above 365 days, or an overdue account |
| 2 | ISM-1648: disable after 45 days of inactivity | Accounts are suspended after 45 days without a sign-in. | A limit above 45 days, or an overdue account |
| 2 | ISM-1387: use jump servers | SSH, remote desktop, and Kubernetes sessions run through Sliprail. | Cloud CLI targets, and Kubernetes targets with no stored token, because people connect to those directly |
| 2 | ISM-1685: manage privileged credentials | Credentials stay in a vault, or are replaced by short-lived SSH certificates. | A target with no stored credential, or a credential that is overdue for replacement |
| 2 | ISM-1509: log privileged access | Requests, approvals, sessions, and commands are written to one audit log. | An audit log that fails its tamper check, or that does not reach your security monitoring system (SIEM). Set `SLIPRAIL_AUDIT_SINK_URL`, or let your SIEM collect it at least once a day with an API token |
| 2 | ISM-1650: log account and group changes | Account and role changes are logged, including roles set by identity provider groups. | The same two problems |
| 2 | ISM-1815: protect logs | Changing or removing an event breaks the audit log's tamper check, which uses a separate key. Recordings are checked for changes too. | No `SLIPRAIL_AUDIT_HMAC_KEY`, a failed tamper check, or an altered recording |
| 3 | ISM-1508: limit access to what is needed | Nobody has permanent access. Each approval covers one person and one target. | Demo mode, or a target that skips approval |
| 3 | ISM-1649: just-in-time administration | Access ends automatically at a set time, and can be ended early. | Emergency (break-glass) access that nobody has reviewed |

## Requirements that need evidence from elsewhere

| Level | Controls |
| --- | --- |
| 1 | ISM-0445, ISM-1175, ISM-1380, ISM-1688, ISM-1689, ISM-1883 |
| 2 | ISM-0123, ISM-0140, ISM-1228, ISM-1687, ISM-1819, ISM-1906 |
| 3 | ISM-0109, ISM-1686, ISM-1861, ISM-1896, ISM-1897, ISM-1898, ISM-1907 |

The report states what to provide for each one.

## Related ISM controls

| Control | How Sliprail supports it |
| --- | --- |
| ISM-1173: MFA for privileged users | TOTP for local accounts. Set `SLIPRAIL_OIDC_REQUIRE_MFA=true` to refuse identity provider sign-ins without MFA. |
| ISM-1682: phishing-resistant MFA | Enforce this in your identity provider. TOTP is not phishing-resistant. |
| ISM-1683: log MFA events | Successful and failed TOTP sign-ins are logged, as are refused identity provider sign-ins. |
| ISM-0421: password length | New local passwords need at least 15 characters. Common words with padding are refused. |
| ISM-1403: account lockout | Local accounts lock for 15 minutes after five failed sign-ins. |
| ISM-0428: session lock | SSH and RDP sessions end after 15 minutes without input. The console and CLI sign out after 15 minutes without activity, and after 8 hours in any case. |
| ISM-0408: sign-in notice | A notice appears at the start of each session and is kept in the recording. |
| ISM-1402: protect stored credentials | Secrets are encrypted with AES-256-GCM, or read from Keyring or Azure Key Vault. Recordings, which can show one, are encrypted too. |
| ISM-1612 and ISM-1613: break-glass use | Emergency access needs an incident reference, lasts up to 15 minutes, is logged as critical, and must be reviewed by someone else, unless self-approval is on. |
| ISM-1983: send logs promptly | If `SLIPRAIL_AUDIT_SINK_URL` is set, each event goes to your SIEM within a few seconds. If the SIEM cannot be reached, it gets the events later. |
| ISM-1988: keep logs for 12 months | Sliprail never deletes audit events, and they stay searchable. |

For APRA CPS 234 and Privacy Act APP 11, the report repeats the data location you entered in the settings. Sliprail cannot verify it, so confirm for yourself where the server, recordings, and backups are.

## Export an evidence pack

Every export reads each recording of the period again and compares it with its hash. The **Compliance** page can show a check that is up to an hour old.

Auditors and administrators can export from **Compliance**, the CLI, or the API:

```sh
sliprail cli compliance --days 30
sliprail cli compliance --days 30 --format html --out evidence.html
sliprail cli compliance --days 30 --framework asd-essentials --format csv --out evidence.csv

# With a compliance:read token
curl -H "Authorization: Bearer $SLIPRAIL_API_TOKEN" \
  "https://pam.example.com.au/api/v1/compliance/export?format=json&days=30&framework=asd-essentials" -o evidence.json
```

An assessor can check the records on their own computer, without having to trust your server:

```sh
sliprail verify-audit --db /data/sliprail.db --json
sliprail verify-archive --file ./sliprail-audit-archive.zip --json
sliprail verify-bundle --file ./sliprail-evidence-sess.zip --json
```

## Update for a new ISM release

ACSC publishes the ISM quarterly. Download `ISM_catalog.json` from the new release, then run:

```sh
python3 -I scripts/update-ism-controls.py ./ISM_catalog.json
go test ./internal/compliance
```

The script stops if ACSC has withdrawn a control that Sliprail cites. Read what changed in `internal/compliance/ism_controls.json` before you commit it, because a reworded control can change what counts as evidence. Releases after September 2026 do not list maturity levels, so leave `essential_eight_levels.json` alone.
