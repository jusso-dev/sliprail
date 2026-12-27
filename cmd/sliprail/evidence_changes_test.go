package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// Someone with two bundles of one server takes an event out of the first, and puts one of the second in its place. Every event is
// signed, and their number is right.
func TestEventOfAnotherSessionInABundle(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	bad := s.connect(s.ask("Just looking around"), []string{"uname -a", "cat /etc/shadow"}, nil)
	good := s.connect(s.ask("Approved change"), []string{"uname -a"}, nil)
	filler := s.bundle(good)
	files := s.bundle(bad)
	if res := s.verify(files); !res.Valid {
		t.Fatalf("INVALID: %q", res.Errors)
	}
	lines := func(raw []byte) []string { return strings.Split(strings.TrimSpace(string(raw)), "\n") }
	action := func(line string) string {
		var r audit.SentinelRecord
		_ = json.Unmarshal([]byte(line), &r)
		ev, _ := r.ToEvent()
		return ev.Action
	}
	all := lines(files["audit-events.jsonl"])
	have := map[int]bool{}
	for _, l := range all {
		have[seqOf(l)] = true
	}
	for i, l := range all[:len(all)-1] {
		if !strings.Contains(action(l), "alert") && !strings.Contains(action(l), "flag") && !strings.Contains(action(l), "policy") {
			continue
		}
		for _, other := range lines(filler["audit-events.jsonl"]) {
			if have[seqOf(other)] {
				continue
			}
			kept := append(append([]string{}, all[:i]...), all[i+1:]...)
			forged := map[string][]byte{}
			for name, data := range files {
				forged[name] = data
			}
			forged["audit-events.jsonl"] = inOrder([]byte(strings.Join(append(kept, other), "\n") + "\n"))
			if res := s.verify(forged); res.Valid {
				t.Errorf("FORGED: %q was replaced by %q of another session, and verify-bundle says OK (hmac_checked=%v)", action(l), action(other), res.HMACChecked)
				return
			}
		}
	}
}

// addRecording adds a finished session with a plain recording.
func (s *evidenceServer) addRecording(like pam.PAMSession, id, ext string, fill func(w io.Writer)) pam.PAMSession {
	s.Helper()
	path := filepath.Join(filepath.Dir(like.RecordingPath), id+ext)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		s.Fatal(err)
	}
	h := sha256.New()
	fill(io.MultiWriter(f, h))
	info, _ := f.Stat()
	_ = f.Close()
	like.ID, like.RecordingPath, like.RecordingKey, like.RecordingSHA256, like.RecordingBytes = id, path, "", hex.EncodeToString(h.Sum(nil)), info.Size()
	if _, err := s.pam.CreateSession(context.Background(), like); err != nil {
		s.Fatal(err)
	}
	return like
}

// docs/operations.md: "run sliprail encrypt-recordings. The server can keep running."
func TestCheckWhileRecordingsAreEncrypted(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	like, err := s.pam.GetSession(context.Background(), s.connect(s.ask("Patch"), []string{"uname -a"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte("x"), 1<<20)
	for i := range 60 {
		s.addRecording(like, fmt.Sprintf("old-%02d", i), ".cast", func(w io.Writer) {
			for range 4 {
				_, _ = w.Write(block)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.pam.EncryptEarlierRecordings(context.Background(), func(id string, err error) {
			if err != nil {
				t.Errorf("%s: %v", id, err)
			}
		})
	}()
	time.Sleep(200 * time.Millisecond)
	check := func() (out struct {
		Report struct {
			Verified, Missing, Corrupted int
			AllIntact                    bool `json:"all_intact"`
		}
	}) {
		s.call("dave", http.MethodPost, "/api/v1/sessions/verify-recordings", nil, &out)
		return out
	}
	during := check()
	<-done
	after := check()
	if !during.Report.AllIntact {
		t.Errorf("%d honest recordings are reported as missing, with a critical event in the audit log", during.Report.Missing)
	}
	if !after.Report.AllIntact {
		t.Error("INVALID: some are really missing")
	}
}

// The recording is gone or cannot be read. The README says so, and verify-bundle should too.
func TestBundleSaysThatItsRecordingIsMissing(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	id := s.connect(s.ask("Patch"), []string{"uname -a"}, nil)
	ses, _ := s.pam.GetSession(context.Background(), id)
	if err := os.WriteFile(ses.RecordingPath, []byte("not what was here"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := s.bundle(id)
	path := filepath.Join(t.TempDir(), "b.zip")
	delete(files, "MANIFEST.sha256")
	buildTestBundleZip(t, path, files, true)
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(s.key))
	var code int
	out := printedBy(t, func() { code = runVerifyBundle([]string{"--file", path}) })
	if !strings.Contains(string(files["README.txt"]), "CHANGED OR DAMAGED") {
		t.Fatal("INVALID")
	}
	if code == 0 && !strings.Contains(out, "The recording is not in this bundle") {
		t.Errorf("the README says CHANGED OR DAMAGED, and verify-bundle says only:\n%s", out)
	}
}

func printedBy(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	was := os.Stdout
	os.Stdout = w
	f()
	os.Stdout = was
	_ = w.Close()
	raw, _ := io.ReadAll(r)
	return string(raw)
}

// The recording of a long remote desktop session is too large for a bundle. The rest of the evidence can still be exported, and the
// recording can be checked on its own.
func TestEvidenceOfALongRemoteDesktop(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	like, err := s.pam.GetSession(context.Background(), s.connect(s.ask("Patch"), []string{"uname -a"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	block := bytes.Repeat([]byte("4.sync,1.0;"), 100_000)
	ses := s.addRecording(like, "desktop", ".guac", func(w io.Writer) {
		for range 130 {
			_, _ = w.Write(block)
		}
	})
	files := s.bundle(ses.ID)
	if readme := string(files["README.txt"]); files["recording.guac"] != nil || !strings.Contains(readme, "unchanged since the session ended, but too large") || !strings.Contains(readme, ses.RecordingSHA256) {
		t.Fatalf("%s", readme)
	}
	if err := checkSeparateRecording(ses.RecordingPath, ses.RecordingSHA256); err != nil {
		t.Error(err)
	}
	if err := os.Truncate(ses.RecordingPath, ses.RecordingBytes-1); err != nil {
		t.Fatal(err)
	}
	if err := checkSeparateRecording(ses.RecordingPath, ses.RecordingSHA256); err == nil {
		t.Error("a changed recording passes")
	}
	if readme := string(s.bundle(ses.ID)["README.txt"]); !strings.Contains(readme, "CHANGED after the session ended, and too large") {
		t.Errorf("%s", readme)
	}
}
