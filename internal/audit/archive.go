package audit

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

// ErrInvalidArchiveWindow is returned when a requested archive time range is malformed or inverted.
var ErrInvalidArchiveWindow = errors.New("invalid audit archive time window")

// ArchiveWindowSummary records the bounds and matched sequence range of a time-bounded audit archive slice.
type ArchiveWindowSummary struct {
	Since             string `json:"since,omitempty"`
	Until             string `json:"until,omitempty"`
	MatchedEvents     int    `json:"matched_events"`
	TotalLedgerEvents int64  `json:"total_ledger_events"`
	FirstSeq          int64  `json:"first_seq,omitempty"`
	LastSeq           int64  `json:"last_seq,omitempty"`
	FirstTimestamp    string `json:"first_timestamp,omitempty"`
	LastTimestamp     string `json:"last_timestamp,omitempty"`
	CheckpointSHA256  string `json:"checkpoint_sha256"`
}

func parseArchiveBound(raw string, endOfDay bool) (time.Time, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false, nil
	}
	if d, ok := store.ParseDay(s, endOfDay); ok {
		return d, true, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true, nil
	}
	return time.Time{}, false, fmt.Errorf("%w: %q must be RFC3339 or YYYY-MM-DD", ErrInvalidArchiveWindow, raw)
}

func formatArchiveBound(t time.Time) string {
	utc := t.UTC()
	if utc.Nanosecond()%int(time.Millisecond) != 0 {
		return utc.Format(time.RFC3339Nano)
	}
	return store.FormatTime(utc)
}

// BuildSignedAuditArchive exports the complete tamper-evident audit ledger in ascending sequence order,
// verifies its SHA-256 / HMAC chain, mints a matching cryptographic WORM Checkpoint anchored to the
// exact exported snapshot, and bundles audit-events.jsonl, checkpoint.json, VERIFY-README.txt, and
// MANIFEST.sha256 into a portable forensic ZIP archive.
func (l *Logger) BuildSignedAuditArchive(ctx context.Context, organisation, dataResidency string) ([]byte, Checkpoint, error) {
	zipBytes, cp, _, err := l.BuildSignedAuditArchiveWindow(ctx, organisation, dataResidency, "", "")
	return zipBytes, cp, err
}

// BuildSignedAuditArchiveWindow builds a signed audit archive and, when since or until is supplied,
// includes window-events.jsonl and window-summary.json alongside the full unbroken hash chain so
// auditors receive both the requested time-bounded slice and offline cryptographic chain proof.
func (l *Logger) BuildSignedAuditArchiveWindow(ctx context.Context, organisation, dataResidency, sinceRaw, untilRaw string) ([]byte, Checkpoint, *ArchiveWindowSummary, error) {
	sinceTime, hasSince, err := parseArchiveBound(sinceRaw, false)
	if err != nil {
		return nil, Checkpoint{}, nil, err
	}
	untilTime, hasUntil, err := parseArchiveBound(untilRaw, true)
	if err != nil {
		return nil, Checkpoint{}, nil, err
	}
	if hasSince && hasUntil && untilTime.Before(sinceTime) {
		return nil, Checkpoint{}, nil, fmt.Errorf("%w: until (%s) must not be before since (%s)", ErrInvalidArchiveWindow, untilRaw, sinceRaw)
	}

	rows, err := l.db.QueryContext(ctx, `
		SELECT seq, event_id, timestamp, action, outcome, severity,
			actor_id, actor_email, actor_role,
			target_id, target_name, session_id, grant_id,
			client_ip, reason, ticket_ref, details_json,
			prev_hash, event_hash, hmac_sig
		FROM audit_events
		ORDER BY seq ASC`)
	if err != nil {
		return nil, Checkpoint{}, nil, fmt.Errorf("query audit ledger for archive: %w", err)
	}
	defer rows.Close()

	events := make([]Event, 0)
	for rows.Next() {
		ev, sErr := scanEvent(rows)
		if sErr != nil {
			return nil, Checkpoint{}, nil, sErr
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, Checkpoint{}, nil, err
	}

	chain := VerifyEvents(events, l.hmacKey)
	if !chain.Valid {
		return nil, Checkpoint{}, nil, fmt.Errorf("cannot build signed audit archive: hash chain invalid at seq %d: %s", chain.BrokenAtSeq, chain.Error)
	}

	var lastEventID, lastEventTS string
	if len(events) > 0 {
		last := events[len(events)-1]
		lastEventID = last.EventID
		lastEventTS = last.Timestamp
	}

	cp := Checkpoint{
		SchemaVersion:      1,
		Organisation:       organisation,
		DataResidency:      dataResidency,
		GeneratedAt:        store.FormatTime(store.NowUTC()),
		FirstSeq:           chain.FirstSeq,
		LastSeq:            chain.LastSeq,
		TotalEvents:        chain.TotalEvents,
		LastEventID:        lastEventID,
		LastEventTimestamp: lastEventTS,
		HeadHash:           chain.HeadHash,
		HMACAnchored:       len(l.hmacKey) > 0,
	}
	digest, err := computeCheckpointSHA256(cp)
	if err != nil {
		return nil, Checkpoint{}, nil, fmt.Errorf("hash archive checkpoint: %w", err)
	}
	cp.CheckpointSHA256 = digest
	if len(l.hmacKey) > 0 {
		cp.CheckpointHMAC = ComputeHMAC(digest, l.hmacKey)
	}

	var jsonlBuf bytes.Buffer
	if err := ExportJSONL(&jsonlBuf, events); err != nil {
		return nil, Checkpoint{}, nil, fmt.Errorf("export archive jsonl: %w", err)
	}

	cpJSON, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return nil, Checkpoint{}, nil, fmt.Errorf("marshal archive checkpoint: %w", err)
	}
	cpJSON = append(cpJSON, '\n')

	type member struct {
		name string
		data []byte
	}
	members := []member{
		{name: "audit-events.jsonl", data: jsonlBuf.Bytes()},
	}

	var winSummary *ArchiveWindowSummary
	windowNotice := ""
	if hasSince || hasUntil {
		matched := make([]Event, 0)
		for _, ev := range events {
			evTime, pErr := store.ParseTime(ev.Timestamp)
			if pErr != nil {
				continue
			}
			if hasSince && evTime.Before(sinceTime) {
				continue
			}
			if hasUntil && evTime.After(untilTime) {
				continue
			}
			matched = append(matched, ev)
		}
		summary := ArchiveWindowSummary{
			MatchedEvents:     len(matched),
			TotalLedgerEvents: chain.TotalEvents,
			CheckpointSHA256:  cp.CheckpointSHA256,
		}
		if hasSince {
			summary.Since = formatArchiveBound(sinceTime)
		}
		if hasUntil {
			summary.Until = formatArchiveBound(untilTime)
		}
		if len(matched) > 0 {
			summary.FirstSeq = matched[0].Seq
			summary.LastSeq = matched[len(matched)-1].Seq
			summary.FirstTimestamp = matched[0].Timestamp
			summary.LastTimestamp = matched[len(matched)-1].Timestamp
		}
		winSummary = &summary

		var winJSONL bytes.Buffer
		if err := ExportJSONL(&winJSONL, matched); err != nil {
			return nil, Checkpoint{}, nil, fmt.Errorf("export window jsonl: %w", err)
		}
		winMetaJSON, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			return nil, Checkpoint{}, nil, fmt.Errorf("marshal window summary: %w", err)
		}
		winMetaJSON = append(winMetaJSON, '\n')

		members = append(members,
			member{name: "window-events.jsonl", data: winJSONL.Bytes()},
			member{name: "window-summary.json", data: winMetaJSON},
		)
		windowNotice = fmt.Sprintf("\nChosen dates:   %s to %s (%d events, in window-events.jsonl)\n",
			summary.Since, summary.Until, summary.MatchedEvents)
	}

	readme := fmt.Sprintf(`Sliprail audit archive
======================
Organisation:   %s
Data location:  %s
Made at (UTC):  %s
Events:         %d to %d (%d in all)
Latest hash:    %s
Signed:         %t%s

How to check it, without a network or the database:
1. Check everything with one command:
   sliprail verify-archive --file <this-archive.zip>

2. Or unpack it, and check the parts yourself:
   sha256sum -c MANIFEST.sha256
   sliprail verify-checkpoint --checkpoint checkpoint.json --file audit-events.jsonl

3. If the log is signed, give the key as well:
   SLIPRAIL_AUDIT_HMAC_KEY="<base64-key>" sliprail verify-archive --file <this-archive.zip>
`, organisation, dataResidency, cp.GeneratedAt, cp.FirstSeq, cp.LastSeq, cp.TotalEvents, cp.HeadHash, cp.HMACAnchored, windowNotice)

	members = append(members,
		member{name: "checkpoint.json", data: cpJSON},
		member{name: "VERIFY-README.txt", data: []byte(readme)},
	)

	var manifestBuf bytes.Buffer
	for _, m := range members {
		sum := sha256.Sum256(m.data)
		fmt.Fprintf(&manifestBuf, "%s  %s\n", hex.EncodeToString(sum[:]), m.name)
	}
	members = append(members, member{name: "MANIFEST.sha256", data: manifestBuf.Bytes()})

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, m := range members {
		fw, wErr := zw.Create(m.name)
		if wErr != nil {
			_ = zw.Close()
			return nil, Checkpoint{}, nil, fmt.Errorf("create zip entry %s: %w", m.name, wErr)
		}
		if _, wErr := fw.Write(m.data); wErr != nil {
			_ = zw.Close()
			return nil, Checkpoint{}, nil, fmt.Errorf("write zip entry %s: %w", m.name, wErr)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, Checkpoint{}, nil, fmt.Errorf("close audit archive zip: %w", err)
	}
	return zipBuf.Bytes(), cp, winSummary, nil
}
