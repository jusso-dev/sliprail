package pam_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestITSMTicketPatternEnforcement(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ticket.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true}, auditLog)
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	admin, _, _, err := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("auth admin: %v", err)
	}
	op, _, _, err := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("auth operator: %v", err)
	}

	svc := pam.NewService(st, auditLog, false, []byte("0123456789abcdef0123456789abcdef"))

	if err := svc.SetTicketPattern("[invalid"); err == nil {
		t.Fatalf("expected invalid regex pattern to fail")
	}
	if err := svc.SetTicketPattern(`^(CHG|INC)-[0-9]{4}-[0-9]{4}$`); err != nil {
		t.Fatalf("set valid ticket pattern: %v", err)
	}

	reqTicket := true
	optTicket := false
	allowBG := true
	tRequired, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-tier0-ticket",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.0.0.10",
		Port:               22,
		Environment:        pam.EnvProduction,
		EAMTier:            0,
		MaxDurationMinutes: 30,
		RequireTicket:      &reqTicket,
		AllowBreakGlass:    &allowBG,
	})
	if err != nil {
		t.Fatalf("create required-ticket target: %v", err)
	}
	tOptional, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-staging-opt-ticket",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.0.0.11",
		Port:               22,
		Environment:        pam.EnvStaging,
		EAMTier:            1,
		MaxDurationMinutes: 30,
		RequireTicket:      &optTicket,
	})
	if err != nil {
		t.Fatalf("create optional-ticket target: %v", err)
	}

	// 1. Standard JIT request: malformed ticket rejected, compliant ticket accepted.
	if _, err := svc.CreateRequest(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tRequired.ID,
		DurationMinutes: 15,
		Reason:          "Apply emergency patch to payment gateway",
		TicketRef:       "random-123",
	}); err == nil || !strings.Contains(err.Error(), "ITSM policy") {
		t.Fatalf("expected ITSM policy error on malformed ticket, got %v", err)
	}

	if _, err := svc.CreateRequest(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tRequired.ID,
		DurationMinutes: 15,
		Reason:          "Apply approved security patch under change control",
		TicketRef:       "CHG-2026-0412",
	}); err != nil {
		t.Fatalf("expected valid CHG ticket to succeed, got %v", err)
	}

	// 2. Break-glass request: malformed incident ticket rejected, compliant INC ticket accepted.
	if _, err := svc.InvokeBreakGlass(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tRequired.ID,
		DurationMinutes: 10,
		Reason:          "P1 production outage mitigation and recovery",
		TicketRef:       "OUTAGE",
	}); err == nil || !strings.Contains(err.Error(), "ITSM policy") {
		t.Fatalf("expected ITSM policy error on malformed break-glass ticket, got %v", err)
	}

	if _, err := svc.InvokeBreakGlass(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tRequired.ID,
		DurationMinutes: 10,
		Reason:          "P1 production outage mitigation and recovery",
		TicketRef:       "INC-2026-9911",
	}); err != nil {
		t.Fatalf("expected valid INC break-glass ticket to succeed, got %v", err)
	}

	// 3. Optional-ticket target: empty ticket is permitted, but a malformed non-empty ticket is rejected.
	if _, err := svc.CreateRequest(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tOptional.ID,
		DurationMinutes: 15,
		Reason:          "Routine staging diagnostics without ticket",
		TicketRef:       "",
	}); err != nil {
		t.Fatalf("expected empty ticket on optional target to succeed, got %v", err)
	}
	if _, err := svc.CreateRequest(ctx, op, "10.1.1.1", pam.CreateRequestInput{
		TargetID:        tOptional.ID,
		DurationMinutes: 15,
		Reason:          "Routine staging diagnostics with bogus ticket",
		TicketRef:       "BOGUS",
	}); err == nil || !strings.Contains(err.Error(), "ITSM policy") {
		t.Fatalf("expected malformed optional ticket to be rejected, got %v", err)
	}
}
