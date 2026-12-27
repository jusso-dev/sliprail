package compliance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestAReportAlwaysChecksEveryRecording(t *testing.T) {
	dir := t.TempDir()
	s := &Service{cfg: &config.Config{RecordingsDir: dir}}
	var sessions []pam.PAMSession
	for i := range 60 {
		path, text := filepath.Join(dir, fmt.Sprintf("%d.cast", i)), fmt.Sprintf("recording %04d", i)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(text))
		sessions = append(sessions, pam.PAMSession{ID: fmt.Sprint(i), Status: pam.SessionEnded, HasRecording: true, RecordingPath: path, RecordingSHA256: hex.EncodeToString(sum[:])})
	}
	sessions[3].Status = pam.SessionActive // still being written
	sessions[4].HasRecording = false

	count := func(reuse time.Duration) int {
		t.Helper()
		unchanged, err := s.unchangedRecordings(context.Background(), sessions, reuse)
		if err != nil {
			t.Fatal(err)
		}
		return len(unchanged)
	}
	if got := count(reuseChecks); got != 58 {
		t.Fatalf("%d of 58 recordings are unchanged", got)
	}

	// Someone who can write to the disk can also set the time of a file back.
	path := sessions[10].RecordingPath
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("recording 9999"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got := count(0); got != 57 {
		t.Fatalf("a report must read every recording, but says that %d are unchanged", got)
	}

	// The page notices a change that shows on the file itself, without waiting for an hour.
	if err := os.WriteFile(sessions[11].RecordingPath, []byte("something else entirely"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sessions[12].RecordingPath); err != nil {
		t.Fatal(err)
	}
	if got := count(reuseChecks); got > 56 {
		t.Fatalf("the page says that %d are unchanged", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.unchangedRecordings(ctx, sessions, 0); err == nil {
		t.Fatal("it went on after the reader had left")
	}
}

func TestCheckOfRecordingEncryption(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	expect := func(on bool, status, summary string) {
		t.Helper()
		if got := checkRecordingEncryption(context.Background(), st, on); got.Status != status || !strings.Contains(got.Summary, summary) {
			t.Errorf("%+v", got)
		}
	}
	expect(true, "pass", "Recordings are encrypted")
	expect(false, "warn", "New recordings are not encrypted")
	add := func(id, status, path, key string) {
		t.Helper()
		if _, err := st.DB().Exec(`PRAGMA foreign_keys = OFF; INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, recording_path, recording_key, started_at, expires_at)
			VALUES (?, '', '', '', 'rdp', '', '', ?, ?, ?, '', '')`, id, status, path, key); err != nil {
			t.Fatal(err)
		}
	}
	add("open desktop", "active", "a.guac", "") // it is encrypted when the session ends
	add("deleted", "ended", "", "")
	add("encrypted", "ended", "b.cast", "key")
	expect(true, "pass", "Recordings are encrypted")
	add("missing", "ended", filepath.Join(t.TempDir(), "gone.cast"), "")
	expect(true, "pass", "Recordings are encrypted")
	earlier := filepath.Join(t.TempDir(), "c.cast")
	if err := os.WriteFile(earlier, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	add("earlier", "ended", earlier, "")
	expect(true, "warn", "but 1 earlier")
	if _, err := st.DB().Exec(`ALTER TABLE pam_sessions DROP COLUMN recording_key`); err != nil {
		t.Fatal(err)
	}
	expect(true, "warn", "not known")
}
