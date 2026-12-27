package sshproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/recfile"
)

func TestRecorderSafeSessionIDNoSymlinkOverwriteAndVerifyConstantTime(t *testing.T) {
	dir := t.TempDir()
	recDir := filepath.Join(dir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// 1. Unsafe session IDs (traversal, slashes, empty) must be rejected immediately.
	for _, badID := range []string{"", "../escape", "sub/file", `sub\file`, "bad space"} {
		if _, err := NewRecorderWithLimit(recDir, badID, "t", 80, 24, 0); err == nil {
			t.Fatalf("expected invalid session ID %q to fail recorder creation", badID)
		}
	}

	// 2. Pre-planted symlink at target recording path must be refused via O_EXCL (outside file untouched!).
	outside := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symlinkPath := filepath.Join(recDir, "ses-symlink.cast")
	if err := os.Symlink(outside, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := NewRecorderWithLimit(recDir, "ses-symlink", "t", 80, 24, 0); err == nil {
		t.Fatalf("expected O_EXCL to refuse writing over pre-planted symlink")
	}
	if raw, err := os.ReadFile(outside); err != nil || string(raw) != "untouched" {
		t.Fatalf("outside victim file was modified: err=%v raw=%q", err, string(raw))
	}

	// 2b. Symlinked recordings root directory must also be rejected.
	symlinkDir := filepath.Join(dir, "rec-dir-link")
	if err := os.Symlink(recDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := NewRecorderWithLimit(symlinkDir, "ses-symlink-dir", "t", 80, 24, 0); err == nil {
		t.Fatalf("expected symlinked recordings directory to fail recorder creation")
	}

	// 3. Legitimate recording creates 0600 file and verifies case-insensitively.
	rec, err := NewRecorderWithLimit(recDir, "ses-valid-01", "Sydney Prod", 120, 34, 4096)
	if err != nil {
		t.Fatalf("create valid recorder: %v", err)
	}
	if err := rec.WriteOutput([]byte("hello sydney\r\n")); err != nil {
		t.Fatalf("write output: %v", err)
	}
	path, digest, _, err := rec.Close()
	if err != nil {
		t.Fatalf("close recorder: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 recording file permissions, got err=%v mode=%v", err, info.Mode().Perm())
	}
	file, err := recfile.Open(path, nil)
	if ok, _, err := VerifyRecording(file, err, strings.ToUpper(digest)); err != nil || !ok {
		t.Fatalf("expected a match that ignores the case, got ok=%v err=%v", ok, err)
	}

	// 4. Nil recorder methods must be no-op safe without panicking.
	var nilRec *Recorder
	if err := nilRec.WriteOutput([]byte("noop")); err != nil {
		t.Fatalf("nil WriteOutput: %v", err)
	}
	if err := nilRec.WriteMarker("noop"); err != nil {
		t.Fatalf("nil WriteMarker: %v", err)
	}
	if nilRec.BytesWritten() != 0 || nilRec.ElapsedSeconds() != 0 {
		t.Fatalf("expected zero metrics from nil recorder")
	}
	if _, _, _, err := nilRec.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
}

func TestSessionBroadcasterEnforcesSpectatorCapAndReleasesSlots(t *testing.T) {
	bc := NewSessionBroadcaster()
	unsubs := make([]func(), 0, maxSpectatorsPerSession)
	for i := 0; i < maxSpectatorsPerSession; i++ {
		_, _, unsub, closed, limitReached := bc.TrySubscribe()
		if closed || limitReached {
			t.Fatalf("spectator %d failed unexpectedly: closed=%v limitReached=%v", i, closed, limitReached)
		}
		unsubs = append(unsubs, unsub)
	}
	if bc.SpectatorCount() != maxSpectatorsPerSession {
		t.Fatalf("expected %d spectators, got %d", maxSpectatorsPerSession, bc.SpectatorCount())
	}

	// Next subscriber past ceiling must receive limitReached=true.
	_, _, _, _, limitReached := bc.TrySubscribe()
	if !limitReached {
		t.Fatalf("expected TrySubscribe past %d spectators to report limitReached=true", maxSpectatorsPerSession)
	}

	// Releasing one spectator opens a slot cleanly.
	unsubs[0]()
	_, _, extraUnsub, closed, limitReached := bc.TrySubscribe()
	if closed || limitReached {
		t.Fatalf("expected freed spectator slot to succeed, got closed=%v limitReached=%v", closed, limitReached)
	}
	extraUnsub()
	for _, u := range unsubs[1:] {
		u()
	}
	bc.Close("ended", "done")
}

func TestStripANSIDefeatsC1ControlCodesAndUnterminatedOSC(t *testing.T) {
	// 8-bit C1 CSI (\u009b31m), stray C1 (\u009d), and unterminated OSC (\x1b]52;c;evil) must all be stripped cleanly.
	raw := "Hello \u009b31mSydney\u009b0m \u009dWorld\x1b]52;c;ZXZpbA=="
	got := StripANSI(raw)
	if strings.Contains(got, "52;c;") || strings.Contains(got, "\u009b") || strings.Contains(got, "\u009d") || strings.Contains(got, "\x1b") {
		t.Fatalf("C1/unterminated OSC leaked into StripANSI output: %q", got)
	}
	if got != "Hello Sydney World" {
		t.Fatalf("unexpected cleaned text: got %q want %q", got, "Hello Sydney World")
	}

	// Preserve clean non-ASCII UTF-8 characters (e.g., currency/accents).
	if gotUTF8 := StripANSI("AUD $50 - café"); !strings.Contains(gotUTF8, "café") {
		t.Fatalf("expected UTF-8 text preserved, got %q", gotUTF8)
	}
}

func TestSessionBroadcasterCloseDeliversTerminatedToSlowSpectator(t *testing.T) {
	bc := NewSessionBroadcaster()
	_, ch, _, closed, limitReached := bc.TrySubscribe()
	if closed || limitReached {
		t.Fatalf("subscribe failed unexpectedly")
	}
	// Saturate spectator channel buffer beyond its 128-event capacity without reading.
	for i := 0; i < 160; i++ {
		bc.PublishOutput([]byte("chunk\n"))
	}
	bc.Close("killed", "Kill switch triggered by approver")

	var last SpectatorEvent
	for ev := range ch {
		last = ev
	}
	if last.Type != "terminated" || last.Status != "killed" || !strings.Contains(last.Reason, "Kill switch") {
		t.Fatalf("expected slow spectator to receive final terminated event, got %+v", last)
	}
}

func TestRecorderKeepsOnlyRealSizes(t *testing.T) {
	r, err := NewRecorderWithLimit(filepath.Join(t.TempDir(), "recordings"), "ses-size", "t", 80, 24, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {120, 40}, {0, 10}, {-1, 5}, {5000, 40}, {80, 24}} {
		if err := r.WriteResize(size[0], size[1]); err != nil {
			t.Fatal(err)
		}
	}
	path, _, _, err := r.Close()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), `"r"`); got != 2 || !strings.Contains(string(raw), `"120x40"`) || !strings.Contains(string(raw), `"80x24"`) {
		t.Fatalf("want one event for each change of size, got %d:\n%s", got, raw)
	}
	var nobody *SessionBroadcaster
	nobody.Resize(80, 24) // a session without a screen has no broadcaster
}
