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

// Approvers hear once more about a request that nobody has decided, and about emergency access that nobody has reviewed.
func TestApproversAreRemindedOnce(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "remind.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger := audit.NewLogger(st, nil)
	accounts := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}, ledger)
	if err := accounts.SeedDemoUsers(ctx); err != nil {
		t.Fatal(err)
	}
	people := map[string]*auth.User{}
	for role, email := range map[string]string{"admin": "carol.admin@acme.demo", "operator": "alice.operator@acme.demo", "approver": "bob.approver@acme.demo"} {
		if people[role], _, _, err = accounts.AuthenticateDemoPersona(ctx, email, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	svc := pam.NewService(st, ledger, false, nil)
	now := time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })
	yes, no, bob := true, false, "bob.approver@acme.demo"
	target, err := svc.CreateTarget(ctx, people["admin"], "", pam.TargetInput{Name: "syd-01", Protocol: pam.ProtocolSSH, Environment: pam.EnvProduction, Hostname: "10.0.0.1", Port: 22,
		MaxDurationMinutes: 60, RequireApproval: &yes, ApprovalsRequired: 1, RequireTicket: &no, AllowBreakGlass: &yes, Approvers: &bob})
	if err != nil {
		t.Fatal(err)
	}
	ask := func() pam.AccessRequest {
		t.Helper()
		r, err := svc.CreateRequest(ctx, people["operator"], "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: "Patch the kernel"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	remind := func(after time.Duration, want ...string) {
		t.Helper()
		now = now.Add(after)
		before, _ := ledger.Query(ctx, audit.QueryFilter{}, true)
		if n, err := svc.RemindAboutWaiting(ctx); err != nil || n != len(want) {
			t.Fatalf("%d reminders, want %d: %v", n, len(want), err)
		}
		events, err := ledger.Query(ctx, audit.QueryFilter{}, true)
		if err != nil {
			t.Fatal(err)
		}
		for i, ev := range events[len(before):] {
			if ev.Action != want[i] || ev.Details["requester_email"] != people["operator"].Email || ev.TargetName != "syd-01" {
				t.Errorf("%+v, want %s", ev, want[i])
			}
			if ev.Action == "access.request_waiting" && ev.Details["approvers"] != bob {
				t.Errorf("the reminder does not say who can decide: %+v", ev.Details)
			}
		}
	}

	first := ask()
	remind(29 * time.Minute)
	remind(time.Minute, "access.request_waiting")
	remind(time.Hour) // not again
	if _, err := svc.ApproveRequest(ctx, people["approver"], "", first.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	second := ask()
	if _, err := svc.DenyRequest(ctx, people["approver"], "", second.ID, "not now"); err != nil {
		t.Fatal(err)
	}
	remind(time.Hour) // somebody has decided it

	if _, err := svc.InvokeBreakGlass(ctx, people["operator"], "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: "Production is down", TicketRef: "INC-1"}); err != nil {
		t.Fatal(err)
	}
	remind(3 * time.Hour)
	remind(time.Hour, "access.review_waiting")
	remind(24 * time.Hour)

	svc.SetPendingRequestTTL(20 * time.Minute) // it would be gone before the usual reminder
	ask()
	remind(10*time.Minute, "access.request_waiting")
}
