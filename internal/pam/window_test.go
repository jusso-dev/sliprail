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

func TestAccessWindowSameDayOvernightAndTimezoneEvaluation(t *testing.T) {
	sydLoc, err := time.LoadLocation("Australia/Sydney")
	if err != nil {
		t.Fatalf("load Australia/Sydney: %v", err)
	}

	bizTarget := pam.Target{
		Name:           "syd-biz-01",
		AllowedDays:    "Mon,Tue,Wed,Thu,Fri",
		WindowStart:    "08:00",
		WindowEnd:      "18:00",
		WindowTimezone: "Australia/Sydney",
	}

	// Wednesday 10:30 AEDT -> inside window.
	wedMorning := time.Date(2026, time.December, 23, 10, 30, 0, 0, sydLoc)
	if ok, reason := pam.EvaluateAccessWindow(bizTarget, wedMorning); !ok {
		t.Fatalf("expected Wednesday 10:30 AEDT allowed, got denied: %s", reason)
	}
	// Wednesday 19:00 AEDT -> outside window.
	wedEvening := time.Date(2026, time.December, 23, 19, 0, 0, 0, sydLoc)
	if ok, _ := pam.EvaluateAccessWindow(bizTarget, wedEvening); ok {
		t.Fatalf("expected Wednesday 19:00 AEDT denied")
	}
	// Saturday 11:00 AEDT -> weekend denied.
	satMorning := time.Date(2026, time.December, 26, 11, 0, 0, 0, sydLoc)
	if ok, _ := pam.EvaluateAccessWindow(bizTarget, satMorning); ok {
		t.Fatalf("expected Saturday 11:00 AEDT denied")
	}

	// Overnight Saturday maintenance window: Sat 22:00 to Sun 04:00 Australia/Sydney!
	overnight := pam.Target{
		Name:           "syd-patch-01",
		AllowedDays:    "Sat",
		WindowStart:    "22:00",
		WindowEnd:      "04:00",
		WindowTimezone: "Australia/Sydney",
	}
	satNight := time.Date(2026, time.December, 26, 23, 15, 0, 0, sydLoc)
	sunEarly := time.Date(2026, time.December, 27, 2, 30, 0, 0, sydLoc)
	sunMorning := time.Date(2026, time.December, 27, 5, 0, 0, 0, sydLoc)
	if ok, reason := pam.EvaluateAccessWindow(overnight, satNight); !ok {
		t.Fatalf("expected Sat 23:15 allowed in Sat overnight window: %s", reason)
	}
	if ok, reason := pam.EvaluateAccessWindow(overnight, sunEarly); !ok {
		t.Fatalf("expected Sun 02:30 allowed (continuation of Sat 22:00-04:00): %s", reason)
	}
	if ok, _ := pam.EvaluateAccessWindow(overnight, sunMorning); ok {
		t.Fatalf("expected Sun 05:00 denied outside overnight window")
	}

	// Australian DST transition test: Australia/Sydney springs forward on Sunday 4 Oct 2026 (02:00 AEST -> 03:00 AEDT)
	// and falls back on Sunday 5 Apr 2026 (03:00 AEDT -> 02:00 AEST). Verify UTC timestamps evaluate accurately.
	dstWindow := pam.Target{
		Name:           "syd-dst-01",
		AllowedDays:    "Sun",
		WindowStart:    "09:00",
		WindowEnd:      "11:00",
		WindowTimezone: "Australia/Sydney",
	}
	// Winter AEST (UTC+10): 2026-07-05 00:00 UTC = 10:00 AEST -> allowed.
	if ok, reason := pam.EvaluateAccessWindow(dstWindow, time.Date(2026, time.July, 5, 0, 0, 0, 0, time.UTC)); !ok {
		t.Fatalf("expected 10:00 AEST allowed: %s", reason)
	}
	// Summer AEDT (UTC+11): 2026-10-04 00:00 UTC = 11:00 AEDT (exclusive end bound!) -> denied.
	if ok, _ := pam.EvaluateAccessWindow(dstWindow, time.Date(2026, time.October, 4, 0, 0, 0, 0, time.UTC)); ok {
		t.Fatalf("expected 11:00 AEDT (00:00 UTC after spring-forward) denied at exclusive end boundary")
	}
	// Summer AEDT: 2026-10-03 22:30 UTC = Sun 2026-10-04 09:30 AEDT -> allowed.
	if ok, reason := pam.EvaluateAccessWindow(dstWindow, time.Date(2026, time.October, 3, 22, 30, 0, 0, time.UTC)); !ok {
		t.Fatalf("expected 09:30 AEDT allowed: %s", reason)
	}

	// Strict weekday parsing must reject non-weekday prefixes like "Monty".
	if _, _, _, _, err := pam.NormaliseAccessWindow("Monty", "08:00", "18:00", "Australia/Sydney"); err == nil {
		t.Fatalf("expected invalid weekday 'Monty' to fail NormaliseAccessWindow")
	}
	if days, _, _, _, err := pam.NormaliseAccessWindow("Monday, Thurs, Friday", "08:00", "18:00", "Australia/Sydney"); err != nil || days != "Mon,Thu,Fri" {
		t.Fatalf("expected valid full/abbreviated weekdays to normalise to Mon,Thu,Fri, got %q (err=%v)", days, err)
	}

	// Corrupt window or unknown timezone MUST fail closed, never open!
	if ok, _ := pam.EvaluateAccessWindow(pam.Target{
		Name:           "corrupt-tz",
		AllowedDays:    "Mon",
		WindowStart:    "08:00",
		WindowEnd:      "18:00",
		WindowTimezone: "Mars/Olympus",
	}, wedMorning); ok {
		t.Fatalf("expected invalid WindowTimezone to fail closed")
	}
	if ok, _ := pam.EvaluateAccessWindow(pam.Target{
		Name:           "corrupt-hours",
		WindowStart:    "bad",
		WindowEnd:      "18:00",
		WindowTimezone: "Australia/Sydney",
	}, wedMorning); ok {
		t.Fatalf("expected corrupt WindowStart to fail closed")
	}
	if ok, _ := pam.EvaluateAccessWindow(pam.Target{
		Name:           "corrupt-days",
		AllowedDays:    "Funday",
		WindowTimezone: "Australia/Sydney",
	}, wedMorning); ok {
		t.Fatalf("expected corrupt AllowedDays to fail closed, never open")
	}
	if ok, _ := pam.EvaluateAccessWindow(pam.Target{
		Name:           "corrupt-half-window",
		WindowEnd:      "18:00",
		WindowTimezone: "Australia/Sydney",
	}, wedMorning); ok {
		t.Fatalf("expected WindowEnd without WindowStart to fail closed, never open")
	}
	if _, _, _, _, err := pam.NormaliseAccessWindow("Mon", "+8:00", "18:00", "Australia/Sydney"); err == nil {
		t.Fatalf("expected signed hour +8:00 rejected")
	}
}

func TestMaintenanceWindowEnforcementAndBreakGlassBypass(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "window.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{
		AuthMode:   config.AuthModeLocal,
		DemoMode:   true,
		SessionTTL: time.Hour,
		BaseURL:    "http://127.0.0.1:8080",
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}

	sydLoc, _ := time.LoadLocation("Australia/Sydney")
	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	// Pin service clock to Sunday 14:00 AEDT (outside Mon-Fri 08:00-18:00).
	currentNow := time.Date(2026, time.December, 27, 14, 0, 0, 0, sydLoc)
	pamSvc.SetClock(func() time.Time { return currentNow.UTC() })

	allowBG := true
	tgt, err := pamSvc.CreateTarget(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", pam.TargetInput{
		Name:            "syd-windowed-prod",
		Protocol:        pam.ProtocolSSH,
		Hostname:        "10.0.2.5",
		Port:            22,
		Environment:     pam.EnvProduction,
		EAMTier:         1,
		AllowedDays:     "Mon,Tue,Wed,Thu,Fri",
		WindowStart:     "08:00",
		WindowEnd:       "18:00",
		WindowTimezone:  "Australia/Sydney",
		AllowBreakGlass: &allowBG,
	})
	if err != nil {
		t.Fatalf("create windowed target: %v", err)
	}

	// 1. Standard JIT request on Sunday must be denied with ErrOutsideAccessWindow + audited!
	_, err = pamSvc.CreateRequest(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Weekend routine check",
	})
	if !errors.Is(err, pam.ErrOutsideAccessWindow) {
		t.Fatalf("expected ErrOutsideAccessWindow on Sunday, got %v", err)
	}

	// 2. Break-glass emergency access STILL succeeds on Sunday AND validates cleanly!
	bgReq, err := pamSvc.InvokeBreakGlass(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-SUN1",
		Reason:          "Emergency Sunday P1 production outage recovery",
	})
	if err != nil {
		t.Fatalf("expected break-glass to bypass maintenance window: %v", err)
	}
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, bgReq.ID, bgReq.RequesterID); err != nil {
		t.Fatalf("expected break-glass grant to validate outside maintenance window: %v", err)
	}

	// 3. Advance clock to Monday 17:55 AEDT -> standard 15-min JIT request succeeds (expires 18:10 AEDT)!
	currentNow = time.Date(2026, time.December, 28, 17, 55, 0, 0, sydLoc)
	stdReq, err := pamSvc.CreateRequest(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Monday business-hours patching",
	})
	if err != nil {
		t.Fatalf("expected standard JIT request allowed on Monday 10:00 AEDT: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, byEmail["bob.approver@acme.demo"], "127.0.0.1", stdReq.ID, "OK"); err != nil {
		t.Fatalf("approve request: %v", err)
	}
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, stdReq.ID, stdReq.RequesterID); err != nil {
		t.Fatalf("expected approved grant valid during window: %v", err)
	}

	// 4. Advance clock past 18:00 AEDT -> existing standard grant is blocked by ValidateActiveGrant!
	currentNow = time.Date(2026, time.December, 28, 18, 5, 0, 0, sydLoc)
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, stdReq.ID, stdReq.RequesterID); !errors.Is(err, pam.ErrOutsideAccessWindow) {
		t.Fatalf("expected ErrOutsideAccessWindow after 18:00 AEDT, got %v", err)
	}

	// Verify access.window_denied audit event recorded and hash chain valid.
	evts, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "access.window_denied", Limit: 10}, false)
	if len(evts) != 1 {
		t.Fatalf("expected 1 access.window_denied event, got %d", len(evts))
	}
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid: err=%v ver=%+v", err, ver)
	}
}
