package pam_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPendingRequestAutomaticExpiry(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pending-exp.db"))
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
	pamSvc.SetPendingRequestTTL(24 * time.Hour)

	baseTime := time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)
	now := baseTime
	pamSvc.SetClock(func() time.Time { return now })

	reqApproval := true
	reqTicket := false
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-pending-exp-01",
		Protocol:           pam.ProtocolSSH,
		Environment:        pam.EnvProduction,
		Hostname:           "10.10.10.10",
		Port:               22,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		ApprovalsRequired:  1,
		RequireTicket:      &reqTicket,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	// 1. Immediate pending request created at T+0.
	immReq, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 15,
		Reason:          "Immediate request that goes unreviewed",
	})
	if err != nil {
		t.Fatalf("create immediate req: %v", err)
	}

	// 2. Scheduled pending request for T+2h (duration 30m -> ends T+2h30m).
	nearSchedReq, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Scheduled window passing without approval",
		StartsAt:        baseTime.Add(2 * time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("create near scheduled req: %v", err)
	}

	// 3. Scheduled pending request for T+72h (far future change window; must survive past 24h!).
	farSchedReq, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Planned maintenance window 3 days ahead",
		StartsAt:        baseTime.Add(72 * time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("create far scheduled req: %v", err)
	}

	// At T+3h: nearSchedReq elapsed -> expired; immReq (<24h) and farSchedReq remain pending!
	now = baseTime.Add(3 * time.Hour)
	expGrants, _, err := pamSvc.ExpireStaleGrants(ctx)
	if err != nil || expGrants != 1 {
		t.Fatalf("at T+3h expected 1 expired pending request, got %d (err=%v)", expGrants, err)
	}
	gotNear, _ := pamSvc.GetRequest(ctx, nearSchedReq.ID)
	gotImm, _ := pamSvc.GetRequest(ctx, immReq.ID)
	gotFar, _ := pamSvc.GetRequest(ctx, farSchedReq.ID)
	if gotNear.Status != pam.RequestExpired || gotImm.Status != pam.RequestPending || gotFar.Status != pam.RequestPending {
		t.Fatalf("unexpected statuses at T+3h: near=%s imm=%s far=%s", gotNear.Status, gotImm.Status, gotFar.Status)
	}

	// At T+25h: immReq (>24h TTL) expires; farSchedReq (starts at T+72h) STILL pending for change board!
	now = baseTime.Add(25 * time.Hour)
	expGrants, _, err = pamSvc.ExpireStaleGrants(ctx)
	if err != nil || expGrants != 1 {
		t.Fatalf("at T+25h expected 1 expired immediate pending request, got %d (err=%v)", expGrants, err)
	}
	gotImm, _ = pamSvc.GetRequest(ctx, immReq.ID)
	gotFar, _ = pamSvc.GetRequest(ctx, farSchedReq.ID)
	if gotImm.Status != pam.RequestExpired || gotFar.Status != pam.RequestPending {
		t.Fatalf("unexpected statuses at T+25h: imm=%s far=%s", gotImm.Status, gotFar.Status)
	}

	// Expired pending request can no longer be approved!
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", immReq.ID, "Late approval"); err == nil {
		t.Fatalf("expected late approval of expired pending request to fail")
	}

	// Verify 2 access.request_expired audit events recorded.
	evts, err := auditLog.Query(ctx, audit.QueryFilter{Action: "access.request_expired", Limit: 10}, false)
	if err != nil || len(evts) != 2 {
		t.Fatalf("expected 2 access.request_expired audit events, got %d (err=%v)", len(evts), err)
	}
}
