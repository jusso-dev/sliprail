package pam

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

type cutsEverything struct{ SessionTerminator }

func (cutsEverything) KillSession(string, string, string, bool) bool { return true }
func (cutsEverything) KillAll(string, string) int                    { return 3 }

// The disk is full when sessions end. They must not stay open in the lists, and what cuts connections must still work.
func TestSessionsThatEndWhileTheDiskIsFull(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	s.SetSessionTerminator(cutsEverything{})
	run := func(sql string) {
		t.Helper()
		if _, err := st.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	run(`PRAGMA foreign_keys = OFF`)
	for _, id := range []string{"s1", "s2"} {
		if _, err := s.CreateSession(ctx, PAMSession{ID: id, GrantID: "g", TargetID: "t", TargetName: "web", Protocol: ProtocolSSH, UserID: "u", UserEmail: "sam@acme.au"}); err != nil {
			t.Fatal(err)
		}
	}
	run(`CREATE TRIGGER full1 BEFORE UPDATE ON pam_sessions BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	run(`CREATE TRIGGER full2 BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)

	admin := &auth.User{ID: "a", Email: "kim@acme.au", Role: auth.RoleAdmin}
	if _, err := s.KillSession(ctx, admin, "", "s2", "Unexpected export"); err == nil || err.Error() != store.DiskFullMessage+" The connection was cut." {
		t.Errorf("kill: %v", err)
	}
	if _, cut, err := s.EnableFreeze(ctx, admin, "", "Containing an incident", true, false); err == nil || cut != 3 || !strings.Contains(err.Error(), "The freeze is not on. Open connections that were cut: 3.") {
		t.Errorf("freeze: %d, %v", cut, err)
	}
	ended := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)
	s.nowFn = func() time.Time { return ended }
	if err := s.FinalizeSession(ctx, "s1", SessionKilled, "", "abc", 7, 4, "system:policy", "A rule"); !store.DiskFull(err) {
		t.Fatalf("got %v", err)
	}
	s.nowFn = func() time.Time { return ended.Add(time.Hour) }
	s.SaveEndedSessions(ctx)
	if ses, _ := s.GetSession(ctx, "s1"); ses.Status != SessionActive {
		t.Fatalf("INVALID: %+v", ses)
	}
	run(`DROP TRIGGER full1`)
	s.SaveEndedSessions(ctx)
	ses, err := s.GetSession(ctx, "s1")
	if err != nil || ses.Status != SessionKilled || ses.EndedAt != store.FormatTime(ended) || ses.TerminatedBy != "system:policy" || ses.CommandCount != 4 || ses.RecordingSHA256 != "abc" {
		t.Errorf("%+v, %v", ses, err)
	}
	if len(s.unsaved) != 0 {
		t.Errorf("%d still wait", len(s.unsaved))
	}
}

// Pruning deletes a file and then saves that. If nothing can be saved, the file has to stay, or a recording is gone and no log says why.
func TestNothingIsPrunedIfTheLogCannotSaySo(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	st, err := store.Open(filepath.Join(dir, "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	s.SetRecordingsDir(dir)
	file := filepath.Join(dir, "s1.cast")
	if err := os.WriteFile(file, []byte("a recording"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, PAMSession{ID: "s1", GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u", Status: SessionEnded, RecordingPath: file, EndedAt: "2026-01-01T00:00:00.000Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON system_settings BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	res, err := s.PruneRecordings(ctx, 30, false, false, "")
	if _, gone := os.Stat(file); !store.DiskFull(err) || res.PrunedSessions != 0 || gone != nil {
		t.Errorf("%+v, %v, file: %v", res, err, gone)
	}
	if _, err := st.DB().Exec(`DROP TRIGGER full`); err != nil {
		t.Fatal(err)
	}
	res, err = s.PruneRecordings(ctx, 30, false, false, "")
	if _, gone := os.Stat(file); err != nil || res.PrunedSessions != 1 || !os.IsNotExist(gone) {
		t.Errorf("%+v, %v, file: %v", res, err, gone)
	}
	var left int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM system_settings WHERE key = 'disk_check'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d rows are left, %v", left, err)
	}
}

// A command that could not be logged did not run, so it does not count, and its row must not stay without its audit event.
func TestACommandAndItsEventAreSavedTogether(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	if _, err := st.DB().Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, PAMSession{ID: "s1", GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u"}); err != nil {
		t.Fatal(err)
	}
	event := audit.Entry{Action: "session.command", SessionID: "s1"}
	if err := s.RecordCommand(ctx, "s1", 1, 1, "uptime", false, true, "", event); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCommand(ctx, "s1", 2, 2, "id", false, true, "", event); !store.DiskFull(err) {
		t.Errorf("got %v", err)
	}
	commands, err := s.ListSessionCommands(ctx, "s1")
	ses, _ := s.GetSession(ctx, "s1")
	if err != nil || len(commands) != 1 || ses.CommandCount != 1 || ses.FlaggedCommandCount != 1 {
		t.Errorf("%d commands, %+v, %v", len(commands), ses, err)
	}
}

func TestTargetWithACredentialThatIsNotThere(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	admin := &auth.User{ID: "a", Email: "kim@acme.au", Role: auth.RoleAdmin}
	in := TargetInput{Name: "web", Protocol: ProtocolSSH, Hostname: "10.0.0.1", Port: 22, Environment: EnvDevelopment, EAMTier: 2, CredentialID: "gone"}
	if _, err := s.CreateTarget(context.Background(), admin, "", in); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("got %v", err)
	}
}
