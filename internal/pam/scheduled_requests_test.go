package pam_test

import (
	"context"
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

func TestScheduledFutureMaintenanceWindowRequests(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	admin, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	op, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")
	approver, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "bob.approver@acme.demo", "127.0.0.1", "test")

	pamSvc := pam.NewService(st, auditLog, false, nil)

	syd, err := time.LoadLocation("Australia/Sydney")
	if err != nil {
		t.Fatalf("load Sydney tz: %v", err)
	}

	// Simulate Tuesday 14:00 Sydney time.
	currentTime := time.Date(2026, 7, 14, 14, 0, 0, 0, syd).UTC()
	pamSvc.SetClock(func() time.Time { return currentTime })

	// Create a target that ONLY permits overnight patching 22:00-04:00 Australia/Sydney.
	reqApproval := true
	reqTicket := false
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-overnight-db-01",
		Protocol:           pam.ProtocolSSH,
		Environment:        pam.EnvProduction,
		Hostname:           "10.20.30.40",
		Port:               22,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		ApprovalsRequired:  1,
		RequireTicket:      &reqTicket,
		WindowStart:        "22:00",
		WindowEnd:          "04:00",
		WindowTimezone:     "Australia/Sydney",
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	// 1. Immediate request at 14:00 AEST must be blocked by the overnight maintenance window.
	if _, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Immediate attempt outside overnight window",
	}); !errors.Is(err, pam.ErrOutsideAccessWindow) {
		t.Fatalf("expected ErrOutsideAccessWindow at 14:00 AEST, got %v", err)
	}

	// 2. Reject starts_at > 7 days out or in the past.
	if _, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Too far ahead",
		StartsAt:        currentTime.Add(10 * 24 * time.Hour).Format(time.RFC3339),
	}); err == nil {
		t.Fatalf("expected error scheduling >7 days in advance")
	}
	if _, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Backdated start",
		StartsAt:        currentTime.Add(-2 * time.Hour).Format(time.RFC3339),
	}); err == nil {
		t.Fatalf("expected error scheduling in the past")
	}

	// 3. Scheduled request for tonight 22:30 AEST (30 min -> 23:00 AEST) SUCCEEDS during Tuesday afternoon!
	schedStart := time.Date(2026, 7, 14, 22, 30, 0, 0, syd).UTC()
	req, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Pre-approved PostgreSQL vacuum during overnight window",
		TicketRef:       "CHG-2026-7401",
		StartsAt:        schedStart.Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("scheduled request failed: %v", err)
	}
	if req.StartsAt != store.FormatTime(schedStart) {
		t.Fatalf("expected starts_at %s, got %s", store.FormatTime(schedStart), req.StartsAt)
	}

	// 4. Approver pre-approves at 14:15 AEST -> expires_at must be 23:00 AEST (NOT 14:45 AEST)!
	currentTime = time.Date(2026, 7, 14, 14, 15, 0, 0, syd).UTC()
	approved, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Pre-approved for 22:30 AEST change")
	if err != nil {
		t.Fatalf("approve scheduled request: %v", err)
	}
	expectedExp := store.FormatTime(schedStart.Add(30 * time.Minute))
	if approved.ExpiresAt != expectedExp {
		t.Fatalf("expected expires_at %s (starts_at + 30m), got %s", expectedExp, approved.ExpiresAt)
	}

	// 5. Attempting to connect early at 15:00 AEST MUST be refused with ErrGrantNotYetActive!
	currentTime = time.Date(2026, 7, 14, 15, 0, 0, 0, syd).UTC()
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, approved.ID, op.ID); !errors.Is(err, pam.ErrGrantNotYetActive) {
		t.Fatalf("expected ErrGrantNotYetActive at 15:00 AEST, got %v", err)
	}

	// 6. At 22:35 AEST (inside scheduled window), ValidateActiveGrant SUCCEEDS!
	currentTime = time.Date(2026, 7, 14, 22, 35, 0, 0, syd).UTC()
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, approved.ID, op.ID); err != nil {
		t.Fatalf("expected ValidateActiveGrant to succeed at 22:35 AEST, got %v", err)
	}

	// 7. At 23:05 AEST (after 30m duration), ValidateActiveGrant rejects as expired!
	currentTime = time.Date(2026, 7, 14, 23, 5, 0, 0, syd).UTC()
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, approved.ID, op.ID); !errors.Is(err, pam.ErrGrantInvalid) {
		t.Fatalf("expected ErrGrantInvalid at 23:05 AEST, got %v", err)
	}
}
