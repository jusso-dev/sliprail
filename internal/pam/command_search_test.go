package pam_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestSearchCommandsEscapesSQLWildcards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "cmdsearch.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		RecordingsDir: filepath.Join(dir, "recordings"),
		DataResidency: "Australia (Sydney)",
		BaseURL:       "http://127.0.0.1:8080",
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	users, err := authSvc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	var admin, operator, approver *auth.User
	for i := range users {
		u := users[i]
		switch u.Email {
		case "carol.admin@acme.demo":
			admin = &u
		case "alice.operator@acme.demo":
			operator = &u
		case "bob.approver@acme.demo":
			approver = &u
		}
	}

	reqApproval := true
	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-search-01",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "127.0.0.1",
		Port:               2222,
		Environment:        pam.EnvProduction,
		EAMTier:            1,
		NetworkPath:        pam.NetworkPathDirect,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		ApprovalsRequired:  1,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Verify SQL LIKE escaping in forensic command search",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	grant, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	sesID := uuid.NewString()
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:         sesID,
		GrantID:    grant.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     operator.ID,
		UserEmail:  operator.Email,
		Status:     pam.SessionActive,
		ExpiresAt:  grant.ExpiresAt,
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	if err := pamSvc.RecordCommand(ctx, sesID, 1, 1.0, "systemctl status nginx", false, false, ""); err != nil {
		t.Fatalf("record cmd 1: %v", err)
	}
	if err := pamSvc.RecordCommand(ctx, sesID, 2, 2.0, "echo 100% cpu_usage_check", false, false, ""); err != nil {
		t.Fatalf("record cmd 2: %v", err)
	}

	// Literal '%' must match only the command containing "100%", not every command.
	pctRes, err := pamSvc.SearchCommands(ctx, "100%", "", false, 50)
	if err != nil || len(pctRes) != 1 || pctRes[0].Seq != 2 {
		t.Fatalf("expected 1 command matching literal '100%%', got %+v (err=%v)", pctRes, err)
	}
	// Bare '%' must not match commands without a literal percent sign.
	barePct, err := pamSvc.SearchCommands(ctx, "%", "", false, 50)
	if err != nil || len(barePct) != 1 || barePct[0].Seq != 2 {
		t.Fatalf("expected only literal '%%' match, got %+v (err=%v)", barePct, err)
	}
	// Literal '_' must match "cpu_usage_check" literally and NOT match "nginx" via "n_inx".
	underRes, err := pamSvc.SearchCommands(ctx, "cpu_usage", "", false, 50)
	if err != nil || len(underRes) != 1 || underRes[0].Seq != 2 {
		t.Fatalf("expected literal underscore match, got %+v (err=%v)", underRes, err)
	}
	noWildcard, err := pamSvc.SearchCommands(ctx, "ng_nx", "", false, 50)
	if err != nil || len(noWildcard) != 0 {
		t.Fatalf("expected '_' not to act as wildcard against 'nginx', got %+v (err=%v)", noWildcard, err)
	}
	// User filter must also escape '_' and '%'.
	if noUser, err := pamSvc.SearchCommands(ctx, "", "a_ice", false, 50); err != nil || len(noUser) != 0 {
		t.Fatalf("expected '_' in userFilter not to wildcard-match alice, got %+v (err=%v)", noUser, err)
	}
	if noPctUser, err := pamSvc.SearchCommands(ctx, "", "%", false, 50); err != nil || len(noPctUser) != 0 {
		t.Fatalf("expected '%%' in userFilter not to match all users, got %+v (err=%v)", noPctUser, err)
	}
}
