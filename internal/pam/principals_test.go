package pam_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestNormaliseAndMatchAllowedPrincipals(t *testing.T) {
	norm, err := pam.NormaliseAllowedPrincipals("Alice@Acme.AU, *@SRE.Acme.AU;\n alice@acme.au ")
	if err != nil {
		t.Fatalf("normalise valid principals: %v", err)
	}
	if norm != "alice@acme.au, *@sre.acme.au" {
		t.Fatalf("unexpected normalised principal list: %q", norm)
	}
	if !pam.IsPrincipalAllowed(norm, "ALICE@acme.au") {
		t.Fatalf("expected exact email match")
	}
	if !pam.IsPrincipalAllowed(norm, "bob@sre.acme.au") {
		t.Fatalf("expected wildcard domain match")
	}
	if pam.IsPrincipalAllowed(norm, "bob@other.acme.au") {
		t.Fatalf("did not expect mismatched subdomain to match")
	}
	// Multi-@ spoofing and lookalike suffix domains must NEVER match wildcard domain rules.
	for _, spoof := range []string{
		"bob@evil@sre.acme.au",
		"bob@evil-sre.acme.au",
		"bob@sub.sre.acme.au",
		"alice@acme.au\n",
		"alice @acme.au",
	} {
		if pam.IsPrincipalAllowed(norm, spoof) {
			t.Fatalf("expected spoofed principal %q to be rejected against %q", spoof, norm)
		}
	}
	if !pam.IsPrincipalAllowed("", "anyone@anywhere.example") {
		t.Fatalf("empty allowlist must allow any authenticated user")
	}

	for _, bad := range []string{"not-an-email", "a*b@acme.au", "alice@*acme.au", "alice@localhost", "alice@acme..au", "a@b@acme.au"} {
		if _, err := pam.NormaliseAllowedPrincipals(bad); err == nil {
			t.Fatalf("expected error for invalid principal rule %q", bad)
		}
	}
}

func TestPerTargetPrincipalScopeEnforcementAndAudit(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "principals.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, VaultKey: key}
	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)

	admin, _ := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "Str0ngPass!2026")
	alice, _ := authSvc.CreateLocalUser(ctx, "alice@sre.acme.au", "Alice SRE", auth.RoleOperator, "Str0ngPass!2026")
	outsider, _ := authSvc.CreateLocalUser(ctx, "eve@contractor.example", "Eve", auth.RoleOperator, "Str0ngPass!2026")
	approver, _ := authSvc.CreateLocalUser(ctx, "bob@acme.au", "Bob", auth.RoleApprover, "Str0ngPass!2026")

	pamSvc := pam.NewService(st, auditLog, false, key)
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:              "syd-tier0-db-01",
		Protocol:          pam.ProtocolSSH,
		Hostname:          "10.0.1.50",
		Port:              22,
		Environment:       pam.EnvProduction,
		EAMTier:           0,
		AllowedPrincipals: "*@sre.acme.au, dba-lead@acme.au",
	})
	if err != nil {
		t.Fatalf("create scoped target: %v", err)
	}

	// 1. Outsider cannot submit a standard JIT request -> ErrPrincipalNotAllowed + audit event.
	if _, err := pamSvc.CreateRequest(ctx, outsider, "203.0.113.10", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Attempt outside principal scope",
		TicketRef:       "CHG-2026-0001",
	}); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("expected ErrPrincipalNotAllowed for outsider JIT request, got %v", err)
	}

	// 2. Outsider also cannot bypass principal scope using break-glass!
	if _, err := pamSvc.InvokeBreakGlass(ctx, outsider, "203.0.113.10", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		Reason:          "Attempting break-glass outside principal allowlist",
		TicketRef:       "INC-2026-9999",
	}); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("expected ErrPrincipalNotAllowed for outsider break-glass, got %v", err)
	}

	// 3. Authorised SRE Alice succeeds and gets approved.
	req, err := pamSvc.CreateRequest(ctx, alice, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Planned PostgreSQL failover inspection",
		TicketRef:       "CHG-2026-0002",
	})
	if err != nil {
		t.Fatalf("expected authorised SRE Alice to create request: %v", err)
	}
	req, err = pamSvc.ApproveRequest(ctx, approver, "10.0.0.6", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve Alice request: %v", err)
	}
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, req.ID, alice.ID); err != nil {
		t.Fatalf("expected active grant valid while Alice is in scope: %v", err)
	}

	// 4. Admin narrows target's AllowedPrincipals removing *@sre.acme.au -> ValidateActiveGrant blocks immediately!
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:              tgt.Name,
		Protocol:          tgt.Protocol,
		Hostname:          tgt.Hostname,
		Port:              tgt.Port,
		Environment:       tgt.Environment,
		EAMTier:           tgt.EAMTier,
		AllowedPrincipals: "dba-lead@acme.au",
	}); err != nil {
		t.Fatalf("narrow allowed principals: %v", err)
	}
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, req.ID, alice.ID); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("expected ValidateActiveGrant to fail with ErrPrincipalNotAllowed after scope narrowed, got %v", err)
	}

	// 5. Verify access.principal_denied high-severity audit events were recorded.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "access.principal_denied", Limit: 10}, false)
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 access.principal_denied audit events, got %d (err=%v)", len(events), err)
	}
}
