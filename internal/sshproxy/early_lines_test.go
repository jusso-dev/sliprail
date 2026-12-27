package sshproxy

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func watchForMade(t *testing.T, r *realShell) {
	t.Helper()
	if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-made", Pattern: `touch made`, Action: "alert", Reason: "Watch for this"}); err != nil {
		t.Fatal(err)
	}
}

func waitForMade(t *testing.T, r *realShell) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(r.dir, "made")); err == nil {
			return
		}
	}
	t.Fatal("the test is wrong, the command did not run")
}

// A command that the operator types while an earlier one is still running must be in the log in full. The word
// "password:" in the command itself is not a question from the host.
func TestTypedAheadCommandIsLogged(t *testing.T) {
	for name, command := range map[string]string{
		"a comment hides it":     "touch made # password:",
		"an ordinary search":     "touch made; grep -c 'password:' /etc/hosts",
		"an ordinary header":     "touch made; echo 'X-Auth-Token: abc'",
		"nothing special at all": "touch made; echo done",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", nil)
			r.play("sleep 2\r", command+"\r", "", "")
			waitForMade(t, r)
			r.play("echo end\r")
			r.guard.Finish()
			if logged := r.logged(); !slices.Contains(logged, command) {
				t.Errorf("%q ran, but the log has %q", command, logged)
			}
		})
	}
}

// With an empty prompt, whatever the command prints decides whether the command itself is in the log.
func TestOutputCannotHideACommand(t *testing.T) {
	t.Parallel()
	r := shellWithFiles(t, "bash", nil)
	const command = "touch made; echo token: x"
	r.play("PS1=\r", command+"\r")
	waitForMade(t, r)
	r.play("echo end\r")
	r.guard.Finish()
	rows := loggedRows(t, r)
	if !inLog(rows, command) && !slices.ContainsFunc(rows, func(r loggedRow) bool { return r.redacted && r.flagged }) {
		t.Errorf("%q ran, but the log has %+v, without an alert", command, rows)
	}
}

// An alert must go out when the command runs, not when the operator next does something.
func TestAlertIsNotHeldBack(t *testing.T) {
	t.Parallel()
	r := shellWithFiles(t, "bash", nil)
	watchForMade(t, r)
	r.play("PS1=\r")
	if r.typeKeys("touch made\r") != nil {
		t.Fatal("blocked")
	}
	waitForMade(t, r)
	time.Sleep(2 * earlyTimeout)
	rows, err := r.pam.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rows, func(c pam.SessionCommand) bool { return c.Flagged }) {
		t.Errorf("two timeouts after it ran there is still no alert and no log entry: %q", r.logged())
	}
}

// Someone runs a command and closes the window at once.
func TestLastCommandIsLoggedInFull(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, shell, nil)
			r.play("PS1=\r")
			if r.typeKeys("touch made\r") != nil {
				t.Fatal("blocked")
			}
			waitForMade(t, r)
			r.guard.Finish()
			rows := loggedRows(t, r)
			// Bash before 5.1 does not say that it reads a line, so with an empty prompt it can be anything.
			leftOut := slices.ContainsFunc(rows, func(r loggedRow) bool { return r.redacted && r.flagged })
			if !inLog(rows, "touch made") && (shell == "zsh" || !leftOut) {
				t.Errorf("the last command ran, but the log has %+v", rows)
			}
		})
	}
}

// If a command cannot be logged, the session must end, even if the next write works.
func TestFailedWriteIsNotForgotten(t *testing.T) {
	db, svc, guard := guardWithDatabase(t)
	send := func([]byte) error { return nil }
	enter := func(line string) {
		t.Helper()
		if _, err := guard.Input([]byte(line), func(b []byte) error { guard.parser.ObserveOutput(b); return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := guard.Input([]byte("\r"), send); err != nil {
			t.Fatal(err)
		}
		guard.ObserveOutput([]byte("\r\n"))
	}
	guard.ObserveOutput([]byte("ready$ "))
	enter("sleep 5")
	enter("touch one")
	enter("touch two")
	if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	guard.ObserveOutput([]byte("ready$ "))
	if _, err := db.Exec(`DROP TRIGGER full`); err != nil {
		t.Fatal(err)
	}
	guard.ObserveOutput([]byte("touch one\r\nready$ "))
	_, err := guard.Input([]byte("x"), send)
	rows, _ := svc.ListSessionCommands(context.Background(), "s")
	var logged []string
	for _, c := range rows {
		logged = append(logged, c.Command)
	}
	if err == nil && !slices.Contains(logged, "touch one") {
		t.Errorf("the session goes on without an error, and the log has %q", logged)
	}
}

func guardWithDatabase(t *testing.T) (*sql.DB, *pam.Service, *CommandGuard) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ledger := audit.NewLogger(st, nil)
	svc := pam.NewService(st, ledger, false, make([]byte, 32))
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('u', 'u@acme.au', 'U', 'admin', 'local', '', '');
		INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 'syd-01', 'ssh', '10.0.0.1', 22, '', '');
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at) VALUES ('g', 't', 'u', 'u@acme.au', 15, 'Patch', 'approved', '');`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSession(context.Background(), pam.PAMSession{ID: "s", GrantID: "g", TargetID: "t", TargetName: "syd-01", Protocol: pam.ProtocolSSH, UserID: "u", UserEmail: "u@acme.au"}); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRecorder(dir, "s", "test", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	return st.DB(), svc, NewCommandGuard(svc, ledger, rec, audit.Entry{ActorEmail: "u@acme.au", SessionID: "s", GrantID: "g", TargetID: "t"}, 1)
}

// The answer to a question stays out of the log, with an alert that says so. A command that was typed right after it
// is in the log.
func TestCommandTypedAfterAnEarlyAnswerIsLogged(t *testing.T) {
	t.Parallel()
	// The question comes once the answer has been typed, however slow this computer is.
	r := shellWithFiles(t, "bash", map[string]string{"ask": "until [ -e typed ]; do sleep 0.1; done; read -s -p 'Password: ' x; echo; sleep 0.3"})
	r.play("bash ask\r", "hunter2\r", "touch made\r")
	if err := os.WriteFile(filepath.Join(r.dir, "typed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.play("")
	waitForMade(t, r)
	r.play("echo end\r")
	r.guard.Finish()
	rows, err := r.pam.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range rows {
		got = append(got, c.Command)
		if c.Redacted != c.Flagged {
			t.Errorf("%q: redacted %v, with an alert %v", c.Command, c.Redacted, c.Flagged)
		}
	}
	if want := []string{"bash ask", redactedInput, "touch made", "echo end"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
