package audit

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

// BuildSignedAuditArchive is WriteSignedAuditArchive for all events, in memory.
func (l *Logger) BuildSignedAuditArchive(ctx context.Context, organisation, dataResidency string) ([]byte, Checkpoint, error) {
	zipBytes, cp, _, err := l.BuildSignedAuditArchiveWindow(ctx, organisation, dataResidency, "", "")
	return zipBytes, cp, err
}

// BuildSignedAuditArchiveWindow is WriteSignedAuditArchive in memory, so it is only for logs that are known to be short.
func (l *Logger) BuildSignedAuditArchiveWindow(ctx context.Context, organisation, dataResidency, sinceRaw, untilRaw string) ([]byte, Checkpoint, *ArchiveWindowSummary, error) {
	var buf bytes.Buffer
	cp, summary, err := l.WriteSignedAuditArchive(ctx, &buf, organisation, dataResidency, sinceRaw, untilRaw)
	if err != nil {
		return nil, Checkpoint{}, nil, err
	}
	return buf.Bytes(), cp, summary, nil
}

// archiveWriter writes the files of an archive one after the other, and notes their hashes for the manifest.
type archiveWriter struct {
	zip      *zip.Writer
	manifest strings.Builder
}

func (a *archiveWriter) add(name string, write func(io.Writer) error) error {
	file, err := a.zip.Create(name)
	if err != nil {
		return fmt.Errorf("create zip entry %s: %w", name, err)
	}
	hash := sha256.New()
	buffered := bufio.NewWriterSize(io.MultiWriter(file, hash), 64*1024)
	if err := write(buffered); err != nil {
		return err
	}
	if err := buffered.Flush(); err != nil {
		return fmt.Errorf("write zip entry %s: %w", name, err)
	}
	fmt.Fprintf(&a.manifest, "%s  %s\n", hex.EncodeToString(hash.Sum(nil)), name)
	return nil
}

func (a *archiveWriter) addText(name, text string) error {
	return a.add(name, func(w io.Writer) error {
		_, err := io.WriteString(w, text)
		return err
	})
}

func (a *archiveWriter) addJSON(name string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", name, err)
	}
	return a.addText(name, string(raw)+"\n")
}

// WriteSignedAuditArchive writes the whole audit log as a ZIP that anyone can check without the server: audit-events.jsonl, a checkpoint of
// exactly these events, instructions, and a manifest. With since or until, it also has the events of that time in a file of their own.
//
// It reads the log in pages and keeps none of it, because a log can be larger than the memory of the server. If the log has been changed,
// it returns an error, but w has got a part of the archive by then.
func (l *Logger) WriteSignedAuditArchive(ctx context.Context, w io.Writer, organisation, dataResidency, sinceRaw, untilRaw string) (Checkpoint, *ArchiveWindowSummary, error) {
	fail := func(err error) (Checkpoint, *ArchiveWindowSummary, error) { return Checkpoint{}, nil, err }
	sinceTime, hasSince, err := parseArchiveBound(sinceRaw, false)
	if err != nil {
		return fail(err)
	}
	untilTime, hasUntil, err := parseArchiveBound(untilRaw, true)
	if err != nil {
		return fail(err)
	}
	if hasSince && hasUntil && untilTime.Before(sinceTime) {
		return fail(fmt.Errorf("%w: until (%s) must not be before since (%s)", ErrInvalidArchiveWindow, untilRaw, sinceRaw))
	}
	inWindow := func(ev Event) bool {
		at, err := store.ParseTime(ev.Timestamp)
		return err == nil && !(hasSince && at.Before(sinceTime)) && !(hasUntil && at.After(untilTime))
	}

	l.verifyMu.RLock()
	earlier := l.verified
	l.verifyMu.RUnlock()

	archive := &archiveWriter{zip: zip.NewWriter(w)}
	chain := newChainVerifier(l.hmacKey)
	var summary ArchiveWindowSummary
	err = archive.add("audit-events.jsonl", func(out io.Writer) error {
		lines := jsonLines(out)
		err := l.eachEvent(ctx, math.MinInt64, math.MaxInt64, func(ev Event) error {
			if !chain.step(ev) {
				return errStop
			}
			if (hasSince || hasUntil) && inWindow(ev) {
				if summary.MatchedEvents++; summary.MatchedEvents == 1 {
					summary.FirstSeq, summary.FirstTimestamp = ev.Seq, ev.Timestamp
				}
				summary.LastSeq, summary.LastTimestamp = ev.Seq, ev.Timestamp
			}
			return lines(withDetails(ev))
		})
		if errors.Is(err, errStop) {
			return nil
		}
		return err
	})
	if err != nil {
		return fail(fmt.Errorf("write the events of the archive: %w", err))
	}
	if err := l.checkNotTruncated(ctx, chain, earlier); err != nil {
		return fail(err)
	}
	verified := chain.result()
	if !verified.Valid {
		return fail(fmt.Errorf("cannot build signed audit archive: hash chain invalid at seq %d: %s", verified.BrokenAtSeq, verified.Error))
	}
	cp, err := l.sealCheckpoint(organisation, dataResidency, verified, chain.lastEventID, chain.lastEventTS)
	if err != nil {
		return fail(err)
	}

	windowNotice := ""
	if hasSince || hasUntil {
		summary.TotalLedgerEvents, summary.CheckpointSHA256 = verified.TotalEvents, cp.CheckpointSHA256
		if hasSince {
			summary.Since = formatArchiveBound(sinceTime)
		}
		if hasUntil {
			summary.Until = formatArchiveBound(untilTime)
		}
		err = archive.add("window-events.jsonl", func(out io.Writer) error {
			if summary.MatchedEvents == 0 {
				return nil
			}
			lines := jsonLines(out)
			return l.eachEvent(ctx, summary.FirstSeq-1, summary.LastSeq, func(ev Event) error {
				if !inWindow(ev) {
					return nil
				}
				return lines(withDetails(ev))
			})
		})
		if err != nil {
			return fail(fmt.Errorf("write the chosen events of the archive: %w", err))
		}
		if err := archive.addJSON("window-summary.json", summary); err != nil {
			return fail(err)
		}
		windowNotice = fmt.Sprintf("\nChosen dates:   %s to %s (%d events, in window-events.jsonl)\n", summary.Since, summary.Until, summary.MatchedEvents)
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

	if err := errors.Join(
		archive.addJSON("checkpoint.json", cp),
		archive.addText("VERIFY-README.txt", readme),
	); err != nil {
		return fail(err)
	}
	manifest, err := archive.zip.Create("MANIFEST.sha256")
	if err != nil {
		return fail(fmt.Errorf("create zip entry MANIFEST.sha256: %w", err))
	}
	if _, err := io.WriteString(manifest, archive.manifest.String()); err != nil {
		return fail(fmt.Errorf("write zip entry MANIFEST.sha256: %w", err))
	}
	if err := archive.zip.Close(); err != nil {
		return fail(fmt.Errorf("close audit archive zip: %w", err))
	}
	if !hasSince && !hasUntil {
		return cp, nil, nil
	}
	return cp, &summary, nil
}
