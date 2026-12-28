package pam

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

func lateEndService(t *testing.T) (*Service, *store.Store, string, func(string)) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	s.SetRecordingsDir(dir)
	run := func(sql string) {
		t.Helper()
		if _, err := st.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	run(`PRAGMA foreign_keys = OFF`)
	return s, st, dir, run
}

// A session ended by itself while the disk was full. Once there is space, a page that somebody opens looks for expired sessions, before the
// end has been saved. The log must not say that the session expired.
func TestEndedSessionDoesNotExpireLater(t *testing.T) {
	ctx := context.Background()
	s, _, _, run := lateEndService(t)
	if _, err := s.CreateSession(ctx, PAMSession{ID: "s1", GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u", ExpiresAt: store.FormatTime(time.Now().Add(-time.Minute))}); err != nil {
		t.Fatal(err)
	}
	run(`CREATE TRIGGER full BEFORE UPDATE ON pam_sessions BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	_ = s.FinalizeSession(ctx, "s1", SessionEnded, "", "", 0, 0, "", "")
	run(`DROP TRIGGER full`)
	if _, _, err := s.ExpireStaleGrants(ctx); err != nil { // GET /api/v1/sessions does this
		t.Fatal(err)
	}
	s.SaveEndedSessions(ctx)
	events, _ := s.audit.Query(ctx, audit.QueryFilter{Action: "session.expired"}, true)
	ses, _ := s.GetSession(ctx, "s1")
	if len(events) != 0 || ses.Status != SessionEnded {
		t.Errorf("%d events say that the session expired, and it has the status %s", len(events), ses.Status)
	}
}

// The second of two recordings cannot be marked as deleted. The log must still say that the first is gone.
func TestPruneThatStopsIsLogged(t *testing.T) {
	ctx := context.Background()
	s, _, dir, run := lateEndService(t)
	for i, id := range []string{"s1", "s2"} {
		file := filepath.Join(dir, id+".cast")
		if err := os.WriteFile(file, []byte("a recording"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateSession(ctx, PAMSession{ID: id, GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u", Status: SessionEnded, RecordingPath: file, EndedAt: store.FormatTime(time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC))}); err != nil {
			t.Fatal(err)
		}
	}
	run(`CREATE TRIGGER full BEFORE UPDATE ON pam_sessions WHEN NEW.id = 's2' BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	res, err := s.PruneRecordings(ctx, 30, false, false, "")
	events, _ := s.audit.Query(ctx, audit.QueryFilter{Action: "recordings.pruned"}, true)
	_, first := os.Stat(filepath.Join(dir, "s1.cast"))
	_, second := os.Stat(filepath.Join(dir, "s2.cast"))
	if err == nil || len(events) != 1 {
		t.Errorf("%d events; deleted: %v, %v; %+v, %v", len(events), os.IsNotExist(first), os.IsNotExist(second), res, err)
	}
}

// Nor may a freeze or the kill switch claim a session that had ended by itself.
func TestEndedSessionIsNotKilledLater(t *testing.T) {
	ctx := context.Background()
	admin := &auth.User{ID: "a", Email: "kim@acme.au", Role: auth.RoleAdmin}
	for name, kill := range map[string]func(s *Service){
		"kill":   func(s *Service) { _, _ = s.KillSession(ctx, admin, "", "s1", "Unexpected export") },
		"freeze": func(s *Service) { _, _, _ = s.EnableFreeze(ctx, admin, "", "Containing an incident", true, false) },
	} {
		s, _, _, run := lateEndService(t)
		if _, err := s.CreateSession(ctx, PAMSession{ID: "s1", GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u"}); err != nil {
			t.Fatal(err)
		}
		run(`CREATE TRIGGER full BEFORE UPDATE ON pam_sessions BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
		_ = s.FinalizeSession(ctx, "s1", SessionEnded, "", "", 0, 0, "", "")
		run(`DROP TRIGGER full`)
		kill(s)
		events, _ := s.audit.Query(ctx, audit.QueryFilter{Action: "session.killed"}, true)
		if ses, _ := s.GetSession(ctx, "s1"); ses.Status != SessionEnded || len(events) != 0 {
			t.Errorf("%s: the session is %s, with %d events", name, ses.Status, len(events))
		}
	}
}

// The disk is full when a session ends. Someone opens the list of sessions and closes the page again, so the context of the request is
// cancelled. The end of the session must still be saved later.
func TestAClosedPageLosesNoEnd(t *testing.T) {
	ctx := context.Background()
	for name, full := range map[string]bool{"disk still full": true, "space again": false} {
		t.Run(name, func(t *testing.T) {
			s, _, _, run := lateEndService(t)
			for _, id := range []string{"s1", "s2"} {
				if _, err := s.CreateSession(ctx, PAMSession{ID: id, GrantID: "g", TargetID: "t", Protocol: ProtocolSSH, UserID: "u"}); err != nil {
					t.Fatal(err)
				}
			}
			run(`CREATE TRIGGER full BEFORE UPDATE ON pam_sessions BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
			for _, id := range []string{"s1", "s2"} {
				_ = s.FinalizeSession(ctx, id, SessionEnded, "x.cast", "abc", 5, 4, "", "")
			}
			if !full {
				run(`DROP TRIGGER full`)
			}
			closed, cancel := context.WithCancel(ctx)
			cancel()
			_, _, _ = s.ExpireStaleGrants(closed) // GET /api/v1/sessions
			if full {
				run(`DROP TRIGGER full`)
			}
			s.SaveEndedSessions(ctx) // the reaper
			for _, id := range []string{"s1", "s2"} {
				if ses, _ := s.GetSession(ctx, id); ses.Status != SessionEnded || ses.RecordingSHA256 != "abc" {
					t.Errorf("LOST: %s is %s, hash %q", id, ses.Status, ses.RecordingSHA256)
				}
			}
		})
	}
}
