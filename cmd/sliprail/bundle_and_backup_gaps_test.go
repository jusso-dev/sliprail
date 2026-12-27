package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/store"
)

func (s *evidenceServer) reviewDB() *store.Store {
	s.Helper()
	st, err := store.Open(filepath.Join(filepath.Dir(s.recordings()), "review.db"))
	if err != nil {
		s.Fatal(err)
	}
	s.Cleanup(func() { _ = st.Close() })
	return st
}

// Somebody deletes the audit events of the last commands of an open session. The commands are still in the database.
func TestDeletedEventsOfAnOpenSession(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	s.connect(s.ask("Patch"), []string{"uname -a", "cat /etc/shadow", "whoami"}, func(id string) {
		if res := s.verify(s.bundle(id)); !res.Valid {
			t.Errorf("INVALID: %q", res.Errors)
		}
		res, err := s.reviewDB().DB().Exec(`DELETE FROM audit_events WHERE session_id = ? AND action = 'session.command' AND details_json NOT LIKE '%uname%'`, id)
		if err != nil {
			t.Error(err)
			return
		}
		n, _ := res.RowsAffected()
		files := s.bundle(id)
		if got := s.verify(files); got.Valid {
			t.Errorf("FORGED: %d audit events were deleted, the bundle passes, and commands.json has cat /etc/shadow: %v", n, strings.Contains(string(files["commands.json"]), "shadow"))
		}
	})
}

// Somebody puts another name on the request in the database.
func TestOtherNameOnTheRequest(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	grant := s.ask("Patch")
	id := s.connect(grant, []string{"uname -a"}, nil)
	if res := s.verify(s.bundle(id)); !res.Valid {
		t.Fatalf("INVALID: %q", res.Errors)
	}
	if _, err := s.reviewDB().DB().Exec(`UPDATE access_requests SET requester_email = 'bob.approver@acme.demo' WHERE id = ?`, grant); err != nil {
		t.Fatal(err)
	}
	if res := s.verify(s.bundle(id)); res.Valid {
		t.Error("FORGED: the bundle says that bob.approver@acme.demo asked for access, the audit log says alice.operator@acme.demo, and it passes")
	}
}

// The kill switch has ended a desktop, and guacd still writes its recording. It has no hash, and is not encrypted.
func TestBackupOfAKilledDesktop(t *testing.T) {
	db, dir := recordedSessions(t, vaultKeyInEnv(t))
	path := filepath.Join(dir, "desk.guac")
	if err := os.WriteFile(path, []byte("payroll on the screen"), 0o600); err != nil {
		t.Fatal(err)
	}
	change(t, db, `INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, started_at, ended_at, expires_at, recording_path)
		SELECT 'desk', grant_id, target_id, target_name, 'rdp', user_id, user_email, 'killed', started_at, ended_at, expires_at, ? FROM pam_sessions WHERE id = 'encrypted'`, path)
	folder := t.TempDir()
	if code, _, stderr := backUp(t, db, folder); code != 0 {
		t.Fatal(stderr)
	}
	if _, contents := filesOf(t, filepath.Join(folder, "recordings")); strings.Contains(contents, "payroll on the screen") {
		t.Error("the unfinished recording of a killed desktop is in the backup without encryption")
	}
}
