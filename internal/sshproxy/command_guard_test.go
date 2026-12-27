package sshproxy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestCommandGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "guard.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	ledger := audit.NewLogger(st, nil)
	svc := pam.NewService(st, ledger, false, make([]byte, 32))
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('u', 'u@acme.au', 'U', 'admin', 'local', '', '');
		INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 'syd-01', 'kubernetes', '10.0.0.1', 6443, '', '');
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at) VALUES ('g', 't', 'u', 'u@acme.au', 15, 'Patch', 'approved', '');`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := svc.CreateSession(ctx, pam.PAMSession{ID: "s", GrantID: "g", TargetID: "t", TargetName: "syd-01", Protocol: pam.ProtocolKubernetes, UserID: "u", UserEmail: "u@acme.au"}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, err := svc.CreateCommandPolicy(ctx, &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-drop", Pattern: `(?i)drop\s+database`, Action: "kill", Reason: "Dropping databases is not allowed",
	}); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	rec, err := NewRecorder(dir, "s", "test", 80, 24)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	guard := NewCommandGuard(svc, ledger, rec, audit.Entry{ActorEmail: "u@acme.au", SessionID: "s", GrantID: "g", TargetID: "t"}, 1)

	discard := func([]byte) error { return nil }
	mustPass := func(input string) {
		t.Helper()
		if blocked, err := guard.Input([]byte(input), discard); err != nil || blocked != nil {
			t.Fatalf("%q was not let through: %v (err=%v)", input, blocked, err)
		}
	}
	mustPass("uptime\r")
	mustPass("cat /etc/shadow\r") // flagged by a built-in rule, but allowed
	guard.ObserveOutput([]byte("[sudo] password for u: "))
	mustPass("hunter2\r")
	if blocked, err := guard.Input([]byte("psql -c 'DROP DATABASE prod'\r"), discard); err != nil || blocked == nil || blocked.Reason != "Dropping databases is not allowed" {
		t.Fatalf("expected the rule to block, got %v (err=%v)", blocked, err)
	}
	if blocked, err := guard.Command("psql -c 'drop database prod'"); err != nil || blocked == nil {
		t.Fatalf("a command that was not typed must follow the same rules, got %v (err=%v)", blocked, err)
	}

	// If the rules cannot be read, nothing may go through unchecked.
	if _, err := st.DB().Exec(`ALTER TABLE command_policies RENAME TO moved`); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.Input([]byte("whoami\r"), discard); err == nil {
		t.Fatalf("a command was let through without checking the rules")
	}
	if _, err := st.DB().Exec(`ALTER TABLE moved RENAME TO command_policies`); err != nil {
		t.Fatal(err)
	}

	cmds, err := svc.ListSessionCommands(ctx, "s")
	if err != nil || len(cmds) != 5 || guard.Count() != 5 {
		t.Fatalf("expected 5 logged commands, got %d (err=%v)", len(cmds), err)
	}
	if cmds[0].Flagged || !cmds[1].Flagged || !cmds[2].Redacted || strings.Contains(cmds[2].Command, "hunter2") {
		t.Fatalf("unexpected command log: %+v", cmds)
	}
	for action, want := range map[string]int{"session.command": 5, "session.command_flagged": 1, "session.policy_killed": 2} {
		events, err := ledger.Query(ctx, audit.QueryFilter{Action: action, Limit: 20}, false)
		if err != nil {
			t.Fatalf("query %s: %v", action, err)
		}
		got := 0
		for _, ev := range events {
			if ev.Action == action && ev.SessionID == "s" && ev.ActorEmail == "u@acme.au" { // the query matches by prefix
				got++
			}
		}
		if got != want {
			t.Errorf("%s: got %d events, want %d", action, got, want)
		}
	}

	if err := rec.WriteInput([]byte("echo piped\n\xff")); err != nil {
		t.Fatalf("record input: %v", err)
	}
	path, _, _, err := rec.Close()
	if err != nil {
		t.Fatalf("close recording: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"i","echo piped\n`) || strings.Contains(string(raw), "hunter2") {
		t.Fatalf("unexpected recording:\n%s", raw)
	}
}
