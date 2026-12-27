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

func newReminderService(t *testing.T, now *time.Time) (*store.Store, *audit.Logger, *pam.Service, map[string]*auth.User, pam.Target) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l := audit.NewLogger(st, nil)
	accounts := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}, l)
	if err := accounts.SeedDemoUsers(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := accounts.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	people := map[string]*auth.User{}
	for i := range all {
		people[string(all[i].Role)] = &all[i]
	}
	svc := pam.NewService(st, l, false, nil)
	svc.SetClock(func() time.Time { return *now })
	yes, no := true, false
	target, err := svc.CreateTarget(ctx, people["admin"], "", pam.TargetInput{Name: "syd-01", Protocol: pam.ProtocolSSH, Environment: pam.EnvProduction, Hostname: "10.0.0.1", Port: 22,
		MaxDurationMinutes: 60, RequireApproval: &yes, ApprovalsRequired: 1, RequireTicket: &no, AllowBreakGlass: &yes})
	if err != nil {
		t.Fatal(err)
	}
	return st, l, svc, people, target
}

// A request with a start time expires when its time is over, which can be before the 30 minutes. The reminder
// then comes sooner.
func TestRequestWithAStartTimeGetsAReminderBeforeItExpires(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)
	_, _, svc, people, target := newReminderService(t, &now)
	req, err := svc.CreateRequest(ctx, people["operator"], "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: "Patch the kernel", StartsAt: store.FormatTime(now.Add(10 * time.Minute))})
	if err != nil {
		t.Fatal(err)
	}
	reminders := 0
	for minute := 1; minute <= 60; minute++ {
		now = now.Add(time.Minute)
		n, err := svc.RemindAboutWaiting(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reminders += n
		if _, _, err := svc.ExpireStaleGrants(ctx); err != nil {
			t.Fatal(err)
		}
		if got, _ := svc.GetRequest(ctx, req.ID); got.Status != pam.RequestPending {
			if reminders == 0 {
				t.Errorf("after %d minutes the request is %s (%s), and approvers got %d reminders", minute, got.Status, got.ReviewNote, reminders)
			}
			return
		}
	}
	t.Fatal("it never expired")
}
