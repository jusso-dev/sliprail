package main

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

// The logs in an archive can be larger than the memory of the computer that checks them, so they are read as streams. All other files are
// small, and are read whole, with the limits of readBoundedZipEntries.
const (
	ledgerFile = "audit-events.jsonl"
	windowFile = "window-events.jsonl"

	// maxVerifyLogBytes ends the check of an archive that was made to fill up time. A log of this size has tens of millions of events.
	maxVerifyLogBytes = 64 << 30
	// maxWindowErrors keeps the report readable.
	maxWindowErrors = 20
)

// splitArchive separates the logs from the other files. Two files with the same name are an error, because programs differ on which one
// they take.
func splitArchive(zr *zip.Reader, fail func(string)) (logs map[string]*zip.File, others *zip.Reader) {
	logs, others = map[string]*zip.File{}, &zip.Reader{}
	for _, f := range zr.File {
		if f.Name != ledgerFile && f.Name != windowFile {
			others.File = append(others.File, f)
			continue
		}
		switch mode := f.FileInfo().Mode(); {
		case logs[f.Name] != nil:
			fail(fmt.Sprintf("duplicate zip entry %q", f.Name))
		case !mode.IsRegular():
			fail(fmt.Sprintf("non-regular zip entry %q (mode %s) rejected", f.Name, mode))
		default:
			logs[f.Name] = f
		}
	}
	return logs, others
}

// logStream reads a log from an archive and works out its hash on the way.
type logStream struct {
	name string
	file io.ReadCloser
	read io.Reader
	hash hash.Hash
	left *io.LimitedReader
}

func openLog(f *zip.File) (*logStream, error) {
	file, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("read zip entry %q: %w", f.Name, err)
	}
	s := &logStream{name: f.Name, file: file, hash: sha256.New(), left: &io.LimitedReader{R: file, N: maxVerifyLogBytes + 1}}
	s.read = io.TeeReader(s.left, s.hash)
	return s, nil
}

// finish reads what is left and compares the hash of the whole file with the manifest.
func (s *logStream) finish(want string) error {
	defer s.file.Close()
	if _, err := io.Copy(io.Discard, s.read); err != nil {
		return fmt.Errorf("read zip entry %q: %w", s.name, err)
	}
	if s.left.N == 0 {
		return fmt.Errorf("zip entry %q exceeds maximum allowed size (%d bytes)", s.name, int64(maxVerifyLogBytes))
	}
	if got := hex.EncodeToString(s.hash.Sum(nil)); subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("SHA-256 mismatch for %q: manifest=%s actual=%s", s.name, want, got)
	}
	return nil
}

// windowCheck compares window-events.jsonl with the whole log while that is being verified. The window must have exactly the events of its
// time, unchanged and in the same order.
type windowCheck struct {
	summary  audit.ArchiveWindowSummary
	since    time.Time
	until    time.Time
	hasSince bool
	hasUntil bool
	hmacKey  []byte
	fail     func(string)

	lines    *bufio.Scanner
	lineNo   int
	got      int   // events in the window file so far
	expected int   // events of the whole log that belong there so far
	prev     int64 // sequence number of the last event of the window file
	first    audit.Event
	last     audit.Event
	errors   int
	apart    bool // the two do not run in step any more, so only their number is still counted
	unread   bool // the window file cannot be read any further
}

// newWindowCheck reads the summary. It returns an error if that does not say which time was asked for.
func newWindowCheck(raw []byte, cp audit.Checkpoint, hmacKey []byte, fail func(string)) (*windowCheck, error) {
	w := &windowCheck{hmacKey: hmacKey, fail: fail}
	if err := json.Unmarshal(raw, &w.summary); err != nil {
		return nil, fmt.Errorf("invalid window-summary.json: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(w.summary.CheckpointSHA256)), []byte(strings.ToLower(cp.CheckpointSHA256))) != 1 {
		fail(fmt.Sprintf("window-summary.json checkpoint_sha256 (%s) does not match checkpoint.json (%s)", w.summary.CheckpointSHA256, cp.CheckpointSHA256))
	}
	if w.summary.TotalLedgerEvents != cp.TotalEvents {
		fail(fmt.Sprintf("window-summary.json total_ledger_events (%d) does not match checkpoint (%d)", w.summary.TotalLedgerEvents, cp.TotalEvents))
	}
	bound := func(name, raw string) (time.Time, bool, error) {
		if raw = strings.TrimSpace(raw); raw == "" {
			return time.Time{}, false, nil
		}
		t, err := store.ParseTime(raw)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("invalid window-summary.json %s timestamp %q: %w", name, raw, err)
		}
		return t, true, nil
	}
	var err error
	if w.since, w.hasSince, err = bound("since", w.summary.Since); err != nil {
		return nil, err
	}
	if w.until, w.hasUntil, err = bound("until", w.summary.Until); err != nil {
		return nil, err
	}
	switch {
	case !w.hasSince && !w.hasUntil:
		return nil, errors.New("window-summary.json must declare at least one of since or until")
	case w.hasSince && w.hasUntil && w.until.Before(w.since):
		return nil, fmt.Errorf("window-summary.json has inverted window: until (%s) precedes since (%s)", w.summary.Until, w.summary.Since)
	}
	return w, nil
}

func (w *windowCheck) report(format string, args ...any) {
	if w.errors++; w.errors <= maxWindowErrors {
		w.fail(fmt.Sprintf(format, args...))
	}
}

// next returns the next event of the window file.
func (w *windowCheck) next() (ev audit.Event, ok bool) {
	// After many errors the rest does not matter, and a small ZIP can have billions of lines.
	for !w.unread && w.errors < maxWindowErrors && w.lines.Scan() {
		w.lineNo++
		line := strings.TrimSpace(w.lines.Text())
		if line == "" {
			continue
		}
		var err error
		if ev, err = audit.ParseLine([]byte(line)); err != nil {
			w.unread = true
			w.report("parse window-events.jsonl: line %d: %v", w.lineNo, err)
			return audit.Event{}, false
		}
		if ev.Seq <= w.prev {
			w.apart = true
			w.report("window-events.jsonl sequence out of order at seq %d (prev %d)", ev.Seq, w.prev)
		}
		if w.got++; w.got == 1 {
			w.first = ev
		}
		w.prev, w.last = ev.Seq, ev
		return ev, true
	}
	if err := w.lines.Err(); err != nil && !w.unread {
		w.unread = true
		w.report("parse window-events.jsonl: %v", err)
	}
	return audit.Event{}, false
}

// see takes the next event of the whole log, which has just been verified.
func (w *windowCheck) see(ev audit.Event) {
	at, err := store.ParseTime(ev.Timestamp)
	if err != nil || w.hasSince && at.Before(w.since) || w.hasUntil && at.After(w.until) {
		return
	}
	w.expected++
	if w.apart {
		return
	}
	got, ok := w.next()
	switch {
	case !ok:
		w.apart = true // finish says how many are missing
	case w.apart: // next has reported it
	case got.Seq != ev.Seq:
		w.apart = true
		w.report("window-events.jsonl completeness mismatch at index %d: got seq %d, expected seq %d for declared window", w.got-1, got.Seq, ev.Seq)
	default:
		w.compare(got, ev)
	}
}

// compare works out the hash of an event of the window again. It must be the one that the verified log has for it. So must the signature,
// which events from before signing was turned on do not have.
func (w *windowCheck) compare(got, verified audit.Event) {
	want := verified.EventHash
	recomputed, err := audit.ComputeHash(got)
	if err != nil ||
		subtle.ConstantTimeCompare([]byte(recomputed), []byte(want)) != 1 ||
		subtle.ConstantTimeCompare([]byte(got.EventHash), []byte(want)) != 1 {
		w.report("window-events.jsonl seq %d hash mismatch against verified ledger", got.Seq)
		return
	}
	if len(w.hmacKey) > 0 && subtle.ConstantTimeCompare([]byte(got.HMACSig), []byte(verified.HMACSig)) != 1 {
		w.report("window-events.jsonl seq %d HMAC signature mismatch", got.Seq)
	}
}

// finish counts what is left in the window file, and compares the summary with it.
func (w *windowCheck) finish() {
	for {
		if _, ok := w.next(); !ok {
			break
		}
	}
	if w.errors >= maxWindowErrors {
		w.fail("window-events.jsonl has too many errors, and was not read to its end")
		return
	}
	s := w.summary
	if w.got != s.MatchedEvents {
		w.fail(fmt.Sprintf("window-events.jsonl contains %d event(s) but window-summary.json declares %d", w.got, s.MatchedEvents))
	}
	if w.got != w.expected {
		w.fail(fmt.Sprintf("window-events.jsonl contains %d event(s) but verified ledger has %d event(s) within declared window [%s, %s]", w.got, w.expected, s.Since, s.Until))
	}
	if w.got == 0 {
		if s.FirstSeq != 0 || s.LastSeq != 0 || s.FirstTimestamp != "" || s.LastTimestamp != "" {
			w.fail(fmt.Sprintf("empty window-events.jsonl declares non-zero range (%d..%d, %q..%q)", s.FirstSeq, s.LastSeq, s.FirstTimestamp, s.LastTimestamp))
		}
		return
	}
	if w.first.Seq != s.FirstSeq || w.last.Seq != s.LastSeq {
		w.fail(fmt.Sprintf("window-summary.json seq range (%d..%d) does not match window-events.jsonl (%d..%d)", s.FirstSeq, s.LastSeq, w.first.Seq, w.last.Seq))
	}
	if s.FirstTimestamp != "" && s.FirstTimestamp != w.first.Timestamp {
		w.fail(fmt.Sprintf("window-summary.json first_timestamp (%s) does not match window-events.jsonl (%s)", s.FirstTimestamp, w.first.Timestamp))
	}
	if s.LastTimestamp != "" && s.LastTimestamp != w.last.Timestamp {
		w.fail(fmt.Sprintf("window-summary.json last_timestamp (%s) does not match window-events.jsonl (%s)", s.LastTimestamp, w.last.Timestamp))
	}
}

// canOpen reports whether there is a file to check. A spelling mistake must not read as if someone had changed the evidence.
func canOpen(path string) bool {
	info, err := os.Stat(path)
	if err == nil && info.IsDir() {
		err = fmt.Errorf("%s is a folder", path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nothing was checked: %v\n", err)
	}
	return err == nil
}
