# Wedgetail SIEM Ingestion Guide

Sliprail exports its tamper-evident hash-chained audit ledger in both **JSONL** (`SliprailAudit_CL` schema) and **CEF:0** (`CEF:0|Sliprail|Sliprail|...`) formats for direct ingestion into Wedgetail SIEM and Microsoft Sentinel.

## Export and Real-Time Push Options

Authenticated `auditor`/`admin` principals or **scoped read-only `audit:read` automation tokens** (`slp_...`) can pull filtered event streams or time-bounded signed archives:

```sh
# Newline-delimited JSON (preserves Sequence, PrevHash, EventHash, and optional HmacSignature)
curl -H "Authorization: Bearer $SLIPRAIL_AUDIT_TOKEN" \
  "https://pam.example.com.au/api/v1/audit/export?format=jsonl" -o sliprail-audit.jsonl

# ArcSight Common Event Format (CEF:0) for syslog/CEF collectors
curl -H "Authorization: Bearer $SLIPRAIL_AUDIT_TOKEN" \
  "https://pam.example.com.au/api/v1/audit/export?format=cef" -o sliprail-audit.cef

# Portable time-bounded signed audit ledger ZIP archive (MANIFEST.sha256 + checkpoint + JSONL)
curl -H "Authorization: Bearer $SLIPRAIL_AUDIT_TOKEN" \
  "https://pam.example.com.au/api/v1/audit/archive?since=2026-12-01&until=2026-12-31" -o sliprail-audit-dec.zip

# Or export directly via the authenticated Sliprail CLI
sliprail cli audit-export --format cef --since 2026-12-01 --out sliprail-audit.cef
sliprail cli archive --since 2026-12-01 --until 2026-12-31 --out sliprail-audit-dec.zip
```

To have Sliprail send each event, set `SLIPRAIL_AUDIT_SINK_URL`, `SLIPRAIL_AUDIT_SINK_FORMAT` (`jsonl` or `cef`) and `SLIPRAIL_AUDIT_SINK_TOKEN`. With `SLIPRAIL_AUDIT_SINK_REQUIRED=true`, nobody can start a session while the SIEM does not take events. `GET /healthz/audit` says whether it does. See [Send the audit log to a SIEM](../../docs/deployment.md#send-the-audit-log-to-a-siem).

See `deploy/sentinel/SliprailAudit_CL.kql` for 49 ready-to-use KQL analytic rules (plus ASIM parser) covering JIT elevation, break-glass, command guardrails, KRL revocation, Tier 0 RDP clipboard blocks, gateway brute-force attempts, RDP redemption failures, and recording storage containment alerts. CEF:0 output automatically escapes delimiters and strips C0/DEL control bytes (NUL, ESC, BEL) to prevent syslog or SIEM terminal injection.

## Offline Integrity Verification

Keep the JSONL export or signed ZIP archive exactly as Sliprail wrote it. Rows that a SIEM exports again are written differently, so these commands refuse them. To verify that no rows were altered, removed, or reordered:

```sh
sliprail verify-audit --file sliprail-audit.jsonl
sliprail verify-archive --file sliprail-audit-dec.zip --json
```

Exit code `0` confirms every event's SHA-256 hash links cleanly from sequence 1 to the head digest; exit code `1` identifies the exact sequence number where tampering occurred.

## CEF Field Mapping

| CEF Extension | Sliprail Field | Notes |
| --- | --- | --- |
| `rt` | `Timestamp` | UTC RFC3339 millisecond timestamp |
| `externalId` | `EventID` | UUIDv4 event identifier |
| `cn1` (`Sequence`) | `Seq` | Monotonic hash-chain sequence number |
| `outcome` | `Outcome` | `success`, `denied`, `refused`, or `failed` |
| `suser` / `suid` / `spriv` | Actor email / ID / role | Principal from verified Entra ID or local session |
| `dhost` / `duid` | Target name / ID | Managed privileged target |
| `src` | `ClientIP` | Operator source IP |
| `cs1` (`SessionId`) | `SessionID` | Correlates `session.started`, `session.command`, `session.killed`, and `session.ended` |
| `cs2` (`GrantId`) | `GrantID` | Links sessions back to the approved JIT access request |
| `cs3` (`TicketRef`) | `TicketRef` | Change or incident ticket reference |
| `cs4` (`EventHash`) | `EventHash` | SHA-256 digest of canonical event payload |
| `cs5` (`PrevHash`) | `PrevHash` | SHA-256 digest of preceding event |
| `reason` | `Reason` | Justification, denial note, or kill-switch reason |
