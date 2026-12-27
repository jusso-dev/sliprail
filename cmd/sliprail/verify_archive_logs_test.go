package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

type archiveFile struct{ name, text string }

// Someone who changes an archive can also write a new manifest, because that is not signed. The check has to notice it from the events.
func TestForgedArchivesAreFound(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	logger := audit.NewLogger(st, key)
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range 40 {
		if _, err := logger.Record(ctx, audit.Entry{Timestamp: day.Add(time.Duration(i) * 24 * time.Hour / 2), Action: "session.command", ActorEmail: "sam@acme.au", Details: map[string]any{"command": fmt.Sprint("uptime ", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	raw, _, summary, err := logger.BuildSignedAuditArchiveWindow(ctx, "Acme", "Australia", "2026-12-05", "2026-12-12")
	if err != nil || summary.MatchedEvents < 10 {
		t.Fatalf("%+v, %v", summary, err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var original []archiveFile
	for _, f := range zr.File {
		rc, _ := f.Open()
		text, _ := io.ReadAll(rc)
		original = append(original, archiveFile{f.Name, string(text)})
	}
	lines := func(files []archiveFile, name string, change func([]string) []string) []archiveFile {
		for i := range files {
			if files[i].name == name {
				files[i].text = strings.Join(change(strings.SplitAfter(strings.TrimSuffix(files[i].text, "\n"), "\n")), "")
			}
		}
		return files
	}
	check := func(files []archiveFile, newManifest bool) AuditArchiveVerificationResult {
		var manifest strings.Builder
		for _, f := range files {
			if f.name != "MANIFEST.sha256" {
				sum := sha256.Sum256([]byte(f.text))
				fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), f.name)
			}
		}
		var out bytes.Buffer
		zw := zip.NewWriter(&out)
		for _, f := range files {
			if f.name == "MANIFEST.sha256" && newManifest {
				f.text = manifest.String()
			}
			w, _ := zw.Create(f.name)
			_, _ = io.WriteString(w, f.text)
		}
		_ = zw.Close()
		path := filepath.Join(t.TempDir(), "a.zip")
		if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return VerifyAuditArchiveFile(path, key)
	}
	if res := check(slices.Clone(original), true); !res.Valid || res.LedgerEventsVerified != 40 || res.WindowEventsVerified != summary.MatchedEvents || res.FilesVerified != 5 {
		t.Fatalf("the original: %+v", res)
	}

	const window, all = "window-events.jsonl", "audit-events.jsonl"
	drop := func(i int) func([]string) []string {
		return func(l []string) []string { return slices.Delete(l, i, i+1) }
	}
	cut := func(l []string) []string { return l[:len(l)-1] }
	for name, c := range map[string]struct {
		change func([]archiveFile) []archiveFile
		says   string
	}{
		"an event missing in the window": {func(f []archiveFile) []archiveFile { return lines(f, window, drop(4)) }, "completeness mismatch"},
		"the last event of the window":   {func(f []archiveFile) []archiveFile { return lines(f, window, cut) }, "but verified ledger has"},
		"the first event of the window":  {func(f []archiveFile) []archiveFile { return lines(f, window, drop(0)) }, "completeness mismatch"},
		"an empty window":                {func(f []archiveFile) []archiveFile { return lines(f, window, func([]string) []string { return nil }) }, "but verified ledger has"},
		"an event twice in the window": {func(f []archiveFile) []archiveFile {
			return lines(f, window, func(l []string) []string { return slices.Insert(l, 3, l[2]) })
		}, "out of order"},
		"two events changed places": {func(f []archiveFile) []archiveFile {
			return lines(f, window, func(l []string) []string { l[2], l[3] = l[3], l[2]; return l })
		}, "completeness mismatch"},
		"a changed command in the window": {func(f []archiveFile) []archiveFile {
			return lines(f, window, func(l []string) []string { l[2] = strings.ReplaceAll(l[2], "uptime", "reboot"); return l })
		}, "hash mismatch"},
		"other details in the window": {func(f []archiveFile) []archiveFile {
			return lines(f, window, func(l []string) []string {
				l[2] = strings.Replace(l[2], `"Details":{"command":"uptime`, `"Details":{"command":"reboot`, 1)
				return l
			})
		}, "not as Sliprail wrote it"},
		"other details in the log": {func(f []archiveFile) []archiveFile {
			return lines(f, all, func(l []string) []string {
				l[30] = strings.Replace(l[30], `"Details":{"command":"uptime`, `"Details":{"command":"reboot`, 1)
				return l
			})
		}, "not as Sliprail wrote it"},
		"text after the window": {func(f []archiveFile) []archiveFile {
			return lines(f, window, func(l []string) []string { return append(l, "\nnot an event\n") })
		}, "parse window-events.jsonl"},
		"the last event of the log":   {func(f []archiveFile) []archiveFile { return lines(f, all, cut) }, "truncated"},
		"an event missing in the log": {func(f []archiveFile) []archiveFile { return lines(f, all, drop(12)) }, "ledger verification failed"},
		"a changed command in the log": {func(f []archiveFile) []archiveFile {
			return lines(f, all, func(l []string) []string { l[30] = strings.ReplaceAll(l[30], "uptime", "reboot"); return l })
		}, "ledger verification failed"},
		"text after the log": {func(f []archiveFile) []archiveFile {
			return lines(f, all, func(l []string) []string { return append(l, "\nnot an event\n") })
		}, "checkpoint verification error"},
		"the log twice": {func(f []archiveFile) []archiveFile { return append(f, archiveFile{all, "{}"}) }, "duplicate zip entry"},
		"no log": {func(f []archiveFile) []archiveFile {
			return slices.DeleteFunc(f, func(x archiveFile) bool { return x.name == all })
		}, "missing audit-events.jsonl"},
		"no window, but its summary": {func(f []archiveFile) []archiveFile {
			return slices.DeleteFunc(f, func(x archiveFile) bool { return x.name == window })
		}, "without window-events.jsonl"},
		"the window, but no summary": {func(f []archiveFile) []archiveFile {
			return slices.DeleteFunc(f, func(x archiveFile) bool { return x.name == "window-summary.json" })
		}, "without window-summary.json"},
		"no manifest": {func(f []archiveFile) []archiveFile {
			return slices.DeleteFunc(f, func(x archiveFile) bool { return x.name == "MANIFEST.sha256" })
		}, "missing MANIFEST.sha256"},
		"only the log": {func(f []archiveFile) []archiveFile { return f[:1] }, "missing MANIFEST.sha256"},
		"other dates in the summary": {func(f []archiveFile) []archiveFile {
			return lines(f, "window-summary.json", func(l []string) []string {
				return []string{strings.ReplaceAll(strings.Join(l, ""), "2026-12-12", "2026-12-10")}
			})
		}, "window-events.jsonl"},
	} {
		t.Run(name, func(t *testing.T) {
			res := check(c.change(slices.Clone(original)), true)
			if got := strings.Join(res.Errors, "; "); res.Valid || !strings.Contains(got, c.says) {
				t.Errorf("valid %v, want %q, got %s", res.Valid, c.says, got)
			}
		})
	}

	// With the manifest as it was, the hash of each log says so too.
	for _, name := range []string{all, window} {
		res := check(lines(slices.Clone(original), name, func(l []string) []string { return append(l, "\n\n") }), false)
		if got := strings.Join(res.Errors, "; "); res.Valid || !strings.Contains(got, "SHA-256 mismatch for \""+name) {
			t.Errorf("%s: %s", name, got)
		}
	}
	unlisted := slices.Clone(original)
	for i := range unlisted {
		if unlisted[i].name == "MANIFEST.sha256" {
			unlisted[i].text = strings.Join(slices.DeleteFunc(strings.SplitAfter(unlisted[i].text, "\n"), func(l string) bool { return strings.Contains(l, all) }), "")
		}
	}
	if res := check(unlisted, false); res.Valid || !strings.Contains(strings.Join(res.Errors, "; "), "unlisted file \""+all) {
		t.Errorf("a log that is not in the manifest: %+v", res.Errors)
	}
}
