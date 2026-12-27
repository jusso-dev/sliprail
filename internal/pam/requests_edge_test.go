package pam_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestRequestStateAtomicityBreakGlassImmutabilityAndExtendGuardrails(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "req-edge.db"))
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
	admin := byEmail["carol.admin@acme.demo"]
	approver := byEmail["bob.approver@acme.demo"]
	auditor := byEmail["dave.auditor@acme.demo"]
	operator := byEmail["alice.operator@acme.demo"]

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	baseNow := time.Date(2026, time.December, 28, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	pamSvc.SetClock(func() time.Time { return curNow })

	allowBG := true
	reqApp := true
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-edge-01",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.0.1.10",
		Port:               22,
		Environment:        pam.EnvProduction,
		EAMTier:            1,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApp,
		AllowBreakGlass:    &allowBG,
		AllowedPrincipals:  "*@acme.demo",
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	// 1. Break-glass post-hoc review is strictly immutable once signed off.
	bg, err := pamSvc.InvokeBreakGlass(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-0099",
		Reason:          "Emergency P1 failover triage",
	})
	if err != nil {
		t.Fatalf("invoke break-glass: %v", err)
	}
	if _, err := pamSvc.ReviewBreakGlass(ctx, auditor, "127.0.0.1", bg.ID, "Verified legitimate P1 incident"); err != nil {
		t.Fatalf("first break-glass review failed: %v", err)
	}
	if _, err := pamSvc.ReviewBreakGlass(ctx, admin, "127.0.0.1", bg.ID, "Attempting to overwrite original review"); !errors.Is(err, pam.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState on second break-glass review overwrite, got %v", err)
	}
	gotBG, _ := pamSvc.GetRequest(ctx, bg.ID)
	if gotBG.BreakGlassReviewedBy != auditor.Email || gotBG.BreakGlassReviewNote != "Verified legitimate P1 incident" {
		t.Fatalf("break-glass review was mutated unexpectedly: %+v", gotBG)
	}

	// 2. Scheduled future grant pre-approved 2 hours early can still be extended cleanly up to MaxDurationMinutes!
	schedStart := curNow.Add(2 * time.Hour)
	schedReq, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 30,
		StartsAt:        store.FormatTime(schedStart),
		Reason:          "Planned maintenance window update",
	})
	if err != nil {
		t.Fatalf("create scheduled request: %v", err)
	}
	schedGrant, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", schedReq.ID, "Pre-approved")
	if err != nil {
		t.Fatalf("approve scheduled request: %v", err)
	}
	curNow = schedStart.Add(5 * time.Minute)
	extended, _, err := pamSvc.ExtendGrant(ctx, approver, "127.0.0.1", schedGrant.ID, 20, "Need 20 more minutes")
	if err != nil {
		t.Fatalf("expected scheduled grant extension within 60m cap to succeed, got %v", err)
	}
	if extended.DurationMinutes != 50 {
		t.Fatalf("expected total duration 50m after extension, got %d", extended.DurationMinutes)
	}
	// Exceeding MaxDurationMinutes (50 + 15 = 65 > 60) must be refused.
	if _, _, err := pamSvc.ExtendGrant(ctx, approver, "127.0.0.1", schedGrant.ID, 15, "Over cap"); err == nil {
		t.Fatalf("expected extension exceeding target MaxDurationMinutes to fail")
	}

	// 3. Placing target into maintenance mode blocks both pending approvals and active grant extensions!
	pendingReq, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Pending before maintenance",
	})
	if err != nil {
		t.Fatalf("create pending request: %v", err)
	}
	if _, _, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", tgt.ID, false, false, "Kernel upgrade"); err != nil {
		t.Fatalf("enable maintenance: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", pendingReq.ID, "Should fail"); err == nil {
		t.Fatalf("expected ApproveRequest to fail while target is in maintenance mode")
	}
	if _, _, err := pamSvc.ExtendGrant(ctx, approver, "127.0.0.1", schedGrant.ID, 5, "Should fail"); err == nil {
		t.Fatalf("expected ExtendGrant to fail while target is in maintenance mode")
	}
	if _, _, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", tgt.ID, true, false, "Maintenance complete"); err != nil {
		t.Fatalf("disable maintenance: %v", err)
	}

	// 4. Narrowing target principal scope blocks extending an existing grant for removed operator!
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:               tgt.Name,
		Protocol:           tgt.Protocol,
		Hostname:           tgt.Hostname,
		Port:               tgt.Port,
		Environment:        tgt.Environment,
		EAMTier:            tgt.EAMTier,
		MaxDurationMinutes: tgt.MaxDurationMinutes,
		AllowedPrincipals:  "carol.admin@acme.demo",
	}); err != nil {
		t.Fatalf("narrow allowed principals: %v", err)
	}
	if _, _, err := pamSvc.ExtendGrant(ctx, approver, "127.0.0.1", schedGrant.ID, 5, "Removed operator"); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("expected ErrPrincipalNotAllowed when extending grant for removed principal, got %v", err)
	}

	// 5. Emergency freeze blocks approving queued pending requests with ErrSystemFrozen.
	if _, _, err := pamSvc.EnableFreeze(ctx, admin, "127.0.0.1", "P1 containment", false, false); err != nil {
		t.Fatalf("enable freeze: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", pendingReq.ID, "During freeze"); !errors.Is(err, pam.ErrSystemFrozen) {
		t.Fatalf("expected ErrSystemFrozen on ApproveRequest during freeze, got %v", err)
	}
	if _, err := pamSvc.LiftFreeze(ctx, admin, "127.0.0.1", "Cleared"); err != nil {
		t.Fatalf("lift freeze: %v", err)
	}

	// 6. Concurrent Approve vs Deny race on the same pending request: exactly ONE wins with zero phantom audits!
	var wg sync.WaitGroup
	var appErr, denyErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, appErr = pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", pendingReq.ID, "Race approve")
	}()
	go func() {
		defer wg.Done()
		_, denyErr = pamSvc.DenyRequest(ctx, admin, "127.0.0.1", pendingReq.ID, "Race deny")
	}()
	wg.Wait()
	if (appErr == nil) == (denyErr == nil) {
		t.Fatalf("expected exactly one of Approve/Deny to win race, got appErr=%v denyErr=%v", appErr, denyErr)
	}

	// 7. Offboarding: disabling a user cancels pending requests, revokes active grants, and blocks approving/extending!
	_, err = pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:               tgt.Name,
		Protocol:           tgt.Protocol,
		Hostname:           tgt.Hostname,
		Port:               tgt.Port,
		Environment:        tgt.Environment,
		EAMTier:            tgt.EAMTier,
		MaxDurationMinutes: tgt.MaxDurationMinutes,
		AllowedPrincipals:  "*@acme.demo",
	})
	if err != nil {
		t.Fatalf("restore allowed principals: %v", err)
	}
	offPending, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Pending before offboarding",
	})
	if err != nil {
		t.Fatalf("create offboarding pending request: %v", err)
	}
	offPending2, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Second pending before offboarding",
	})
	if err != nil {
		t.Fatalf("create second pending request: %v", err)
	}
	// Mark user disabled directly to test ApproveRequest guard even before RevokeAllForUser runs.
	if _, err := st.DB().ExecContext(ctx, `UPDATE users SET enabled = 0 WHERE id = ?`, operator.ID); err != nil {
		t.Fatalf("disable operator in db: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", offPending.ID, "Should fail for disabled user"); err == nil {
		t.Fatalf("expected ApproveRequest to refuse approving a request for a disabled user")
	}
	// Running RevokeAllForUser cancels both pending requests and revokes active grants with an audit event!
	revGrants, _ := pamSvc.RevokeAllForUser(ctx, operator.ID, admin.Email, "Employee departed")
	if revGrants < 1 {
		t.Fatalf("expected at least 1 active grant revoked on offboarding, got %d", revGrants)
	}
	for _, pid := range []string{offPending.ID, offPending2.ID} {
		got, _ := pamSvc.GetRequest(ctx, pid)
		if got.Status != pam.RequestCancelled {
			t.Fatalf("expected pending request %s cancelled on offboarding, got %s", pid, got.Status)
		}
	}
	offEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "user.offboard_access_revoked", Limit: 10}, false)
	if len(offEvents) != 1 {
		t.Fatalf("expected 1 user.offboard_access_revoked audit event, got %d", len(offEvents))
	}

	if ver, err := auditLog.VerifyChain(ctx); err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after concurrent state transitions: err=%v ver=%+v", err, ver)
	}
}

func TestCLITicketDisabledUserRefusalAndShellSafeQuoting(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "cli-ticket-edge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour, BaseURL: "http://127.0.0.1:8080"}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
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

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	k8sTarget, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:        "syd-eks-prod",
		Protocol:    pam.ProtocolKubernetes,
		Hostname:    "eks.syd.internal",
		Port:        6443,
		Environment: pam.EnvProduction,
		EAMTier:     1,
		Metadata: map[string]string{
			"namespace":         "prod; rm -rf /\n",
			"impersonate_group": "$(whoami)'admin",
		},
	})
	if err != nil {
		t.Fatalf("create k8s target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        k8sTarget.ID,
		DurationMinutes: 15,
		Reason:          "Inspect pods in Sydney cluster",
	})
	if err != nil {
		t.Fatalf("create k8s request: %v", err)
	}
	grant, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve k8s request: %v", err)
	}

	ticket, err := pamSvc.IssueCLITicket(ctx, operator, "127.0.0.1", grant.ID)
	if err != nil {
		t.Fatalf("issue cli ticket: %v", err)
	}
	if strings.Contains(ticket.Command, "\n") || !strings.Contains(ticket.Command, "--namespace='prod; rm -rf /'") || !strings.Contains(ticket.Command, `--as-group='$(whoami)'\''admin'`) {
		t.Fatalf("expected shell-safe single-quoted kubectl snippet, got %q", ticket.Command)
	}

	verifyIn := pam.CLITicketVerifyInput{
		TicketID:  ticket.TicketID,
		GrantID:   ticket.GrantID,
		TargetID:  ticket.TargetID,
		Principal: ticket.Principal,
		ExpiresAt: ticket.ExpiresAt,
		Signature: ticket.Signature,
	}
	if ver := pamSvc.VerifyCLITicket(ctx, verifyIn, "127.0.0.1"); !ver.Valid {
		t.Fatalf("expected valid CLI ticket for active user, got %+v", ver)
	}

	// Disabling the requester account must immediately invalidate ticket verification even if grant row was not yet revoked!
	if _, err := st.DB().ExecContext(ctx, `UPDATE users SET enabled = 0 WHERE id = ?`, operator.ID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	verDisabled := pamSvc.VerifyCLITicket(ctx, verifyIn, "127.0.0.1")
	if verDisabled.Valid || !strings.Contains(verDisabled.Reason, "turned off") {
		t.Fatalf("expected CLI ticket verification denied for disabled user, got %+v", verDisabled)
	}
}

func TestAutoApproveFreezeBreakGlassCIDRDisabledGrantAndConcurrentExtendCAS(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "req-hardening.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour, BaseURL: "http://127.0.0.1:8080"}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}
	admin := byEmail["carol.admin@acme.demo"]
	approver := byEmail["bob.approver@acme.demo"]
	operator := byEmail["alice.operator@acme.demo"]

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))

	reqAppFalse := false
	allowBG := true
	autoTgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-dev-auto",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.0.2.10",
		Port:               22,
		Environment:        pam.EnvDevelopment,
		EAMTier:            2,
		MaxDurationMinutes: 30,
		RequireApproval:    &reqAppFalse,
		AllowBreakGlass:    &allowBG,
		AllowedCIDRs:       "10.0.0.0/8",
	})
	if err != nil {
		t.Fatalf("create auto target: %v", err)
	}

	// 1. Auto-approve target refuses minting a new grant during active emergency freeze.
	if _, _, err := pamSvc.EnableFreeze(ctx, admin, "127.0.0.1", "Incident containment", false, false); err != nil {
		t.Fatalf("enable freeze: %v", err)
	}
	if _, err := pamSvc.CreateRequest(ctx, operator, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        autoTgt.ID,
		DurationMinutes: 15,
		Reason:          "Should be blocked during freeze",
	}); !errors.Is(err, pam.ErrSystemFrozen) {
		t.Fatalf("expected ErrSystemFrozen on auto-approve target during freeze, got %v", err)
	}
	if _, err := pamSvc.LiftFreeze(ctx, admin, "127.0.0.1", "Cleared"); err != nil {
		t.Fatalf("lift freeze: %v", err)
	}

	// 2. Break-glass enforces target source-IP CIDR allowlist.
	if _, err := pamSvc.InvokeBreakGlass(ctx, operator, "198.51.100.42", pam.CreateRequestInput{
		TargetID:        autoTgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-4411",
		Reason:          "Break-glass from outside office CIDR",
	}); !errors.Is(err, pam.ErrSourceIPNotAllowed) {
		t.Fatalf("expected ErrSourceIPNotAllowed for break-glass outside AllowedCIDRs, got %v", err)
	}
	if _, err := pamSvc.InvokeBreakGlass(ctx, operator, "10.1.2.3", pam.CreateRequestInput{
		TargetID:        autoTgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-4411",
		Reason:          "Break-glass from permitted internal CIDR",
	}); err != nil {
		t.Fatalf("expected break-glass from permitted CIDR to succeed, got %v", err)
	}

	// 3. Oversized request justification (>1000 runes) and review note (>500 runes) rejected.
	if _, err := pamSvc.CreateRequest(ctx, operator, "10.1.2.3", pam.CreateRequestInput{
		TargetID:        autoTgt.ID,
		DurationMinutes: 15,
		Reason:          strings.Repeat("r", 1001),
	}); err == nil {
		t.Fatalf("expected >1000-char reason rejected")
	}

	// 4. Concurrent ExtendGrant CAS: two approvers simultaneously extending a 15m grant (max 30m) by +15m -> strictly 1 wins!
	grant, err := pamSvc.CreateRequest(ctx, operator, "10.1.2.3", pam.CreateRequestInput{
		TargetID:        autoTgt.ID,
		DurationMinutes: 15,
		Reason:          "Concurrent extend test",
	})
	if err != nil {
		t.Fatalf("create auto grant: %v", err)
	}
	if _, _, err := pamSvc.ExtendGrant(ctx, approver, "10.1.2.3", grant.ID, 15, strings.Repeat("n", 501)); err == nil {
		t.Fatalf("expected >500-char extension note rejected")
	}
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, errA = pamSvc.ExtendGrant(ctx, approver, "10.1.2.3", grant.ID, 15, "Approver A extend")
	}()
	go func() {
		defer wg.Done()
		_, _, errB = pamSvc.ExtendGrant(ctx, admin, "10.1.2.3", grant.ID, 15, "Admin B extend")
	}()
	wg.Wait()
	if (errA == nil) == (errB == nil) {
		t.Fatalf("expected strictly 1 concurrent ExtendGrant to win CAS, got errA=%v errB=%v", errA, errB)
	}
	gotGrant, _ := pamSvc.GetRequest(ctx, grant.ID)
	if gotGrant.DurationMinutes != 30 {
		t.Fatalf("expected final duration 30m after single winning extension, got %d", gotGrant.DurationMinutes)
	}

	// 5. ValidateActiveGrant rejects an approved grant if the user account is disabled in DB.
	if _, err := st.DB().ExecContext(ctx, `UPDATE users SET enabled = 0 WHERE id = ?`, operator.ID); err != nil {
		t.Fatalf("disable operator: %v", err)
	}
	if _, _, err := pamSvc.ValidateActiveGrant(ctx, grant.ID, operator.ID); err == nil || !strings.Contains(err.Error(), "turned off") {
		t.Fatalf("expected ValidateActiveGrant to reject disabled account, got %v", err)
	}
}

type targetLifecycleTerminator struct {
	mu     sync.Mutex
	killed []string
	onKill func(sessionID string)
}

func (f *targetLifecycleTerminator) KillSession(sessionID, _, _ string, _ bool) bool {
	f.mu.Lock()
	f.killed = append(f.killed, sessionID)
	cb := f.onKill
	f.mu.Unlock()
	if cb != nil {
		cb(sessionID)
	}
	return true
}
func (f *targetLifecycleTerminator) KillByGrant(_, _, _ string, _ bool) int { return 0 }
func (f *targetLifecycleTerminator) KillAll(_, _ string) int                { return 0 }

func TestTargetMaintenanceAndDeleteRevokeLiveSessionsAndCertsAndPromoteTier0(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "target-lifecycle.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}
	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	admin, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	operator, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	term := &targetLifecycleTerminator{}
	pamSvc.SetSessionTerminator(term)
	var revokedCertSessions []string
	pamSvc.SetCertRevocationHook(func(_ context.Context, _ *auth.User, _, sessionID, _, _ string) {
		if sessionID != "" {
			revokedCertSessions = append(revokedCertSessions, sessionID)
		}
	})

	reqAppFalse := false
	reqTicketFalse := false
	t1, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-tier1-host",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.30.0.10",
		Port:               22,
		Environment:        pam.EnvStaging,
		EAMTier:            1,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqAppFalse,
		RequireTicket:      &reqTicketFalse,
	})
	if err != nil {
		t.Fatalf("create t1: %v", err)
	}
	t2, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-tier1-other",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.30.0.11",
		Port:               22,
		Environment:        pam.EnvStaging,
		EAMTier:            1,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqAppFalse,
	})
	if err != nil {
		t.Fatalf("create t2: %v", err)
	}

	// 1. Promoting a Tier 1 staging target to Tier 0 production defaults RequireTicket=true and RequireApproval=true.
	promoted, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", t1.ID, pam.TargetInput{
		Name:               t1.Name,
		Protocol:           pam.ProtocolSSH,
		Hostname:           t1.Hostname,
		Port:               22,
		Environment:        pam.EnvProduction,
		EAMTier:            0,
		MaxDurationMinutes: 30,
	})
	if err != nil {
		t.Fatalf("promote t1 to Tier 0 prod: %v", err)
	}
	if !promoted.RequireTicket || !promoted.RequireApproval {
		t.Fatalf("expected promoted Tier 0 prod target to enforce require_ticket and require_approval, got %+v", promoted)
	}
	// Renaming t2 to t1's name returns clean duplicate error.
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", t2.ID, pam.TargetInput{
		Name:               t1.Name,
		Protocol:           pam.ProtocolSSH,
		Hostname:           t2.Hostname,
		Port:               22,
		Environment:        pam.EnvStaging,
		EAMTier:            1,
		MaxDurationMinutes: 30,
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected clean duplicate target name error, got %v", err)
	}

	// 2. Seed an active session on t2 where the live terminator synchronously flips DB status before UPDATE runs.
	grant, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        t2.ID,
		DurationMinutes: 15,
		Reason:          "Maintenance kill test",
	})
	if err != nil {
		t.Fatalf("create grant: %v", err)
	}
	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-maint-1",
		GrantID:    grant.ID,
		TargetID:   t2.ID,
		TargetName: t2.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     operator.ID,
		UserEmail:  operator.Email,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(store.NowUTC().Add(15 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}
	term.onKill = func(sid string) {
		_ = pamSvc.FinalizeSession(ctx, sid, pam.SessionKilled, "", "", 0, 0, admin.Email, "handler sealed")
	}

	if _, _, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", t2.ID, false, true, strings.Repeat("x", 501)); err == nil {
		t.Fatalf("expected >500-char maintenance reason rejected")
	}
	_, killed, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", t2.ID, false, true, "Kernel upgrade")
	if err != nil {
		t.Fatalf("SetTargetEnabled maintenance: %v", err)
	}
	if killed != 1 {
		t.Fatalf("expected sessions_killed=1 even when live handler already finalised DB row, got %d", killed)
	}
	if len(revokedCertSessions) != 1 || revokedCertSessions[0] != "ses-maint-1" {
		t.Fatalf("expected SSH CA cert revocation hook fired on target maintenance kill, got %v", revokedCertSessions)
	}

	// 3. DeleteTarget must also terminate any active sessions and invoke cert revocation hook before deleting the target!
	term.onKill = nil
	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-del-1",
		GrantID:    grant.ID,
		TargetID:   t2.ID,
		TargetName: t2.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     operator.ID,
		UserEmail:  operator.Email,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(store.NowUTC().Add(15 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("create second active session: %v", err)
	}
	if _, err := pamSvc.KillSession(ctx, admin, "127.0.0.1", "ses-del-1", strings.Repeat("k", 501)); err == nil {
		t.Fatalf("expected >500-char kill reason rejected")
	}
	if err := pamSvc.DeleteTarget(ctx, admin, "127.0.0.1", t2.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	if len(revokedCertSessions) != 2 || revokedCertSessions[1] != "ses-del-1" {
		t.Fatalf("expected DeleteTarget to revoke active session certs before cascade delete, got %v", revokedCertSessions)
	}
}

func TestFailClosedFreezeAndCancelledContextInRequests(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "fail-closed-requests.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}
	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	admin, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	approver, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "bob.approver@acme.demo", "127.0.0.1", "test")
	operator, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	allowBG := true
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-fail-closed-k8s",
		Protocol:           pam.ProtocolKubernetes,
		Hostname:           "aks.au.example",
		Port:               443,
		Environment:        pam.EnvProduction,
		EAMTier:            1,
		MaxDurationMinutes: 60,
		AllowBreakGlass:    &allowBG,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Verify fail-closed freeze and context cancellation checks",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	approved, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "approved")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}
	ticket, err := pamSvc.IssueCLITicket(ctx, operator, "127.0.0.1", approved.ID)
	if err != nil {
		t.Fatalf("issue cli ticket: %v", err)
	}

	// Nil user must fail closed on IssueCLITicket.
	if _, err := pamSvc.IssueCLITicket(ctx, nil, "127.0.0.1", approved.ID); !errors.Is(err, pam.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for nil user in IssueCLITicket, got %v", err)
	}

	// Cancelled context must fail closed across break-glass, approve, extend, validate, and CLI ticket verify.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()

	if _, err := pamSvc.InvokeBreakGlass(cancelledCtx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		Reason:          "Emergency outage requiring break glass",
		TicketRef:       "INC-2026-999",
	}); err == nil {
		t.Fatalf("expected InvokeBreakGlass to fail closed on cancelled context")
	}
	if _, err := pamSvc.ApproveRequest(cancelledCtx, approver, "127.0.0.1", req.ID, "ok"); err == nil {
		t.Fatalf("expected ApproveRequest to fail closed on cancelled context")
	}
	if _, _, err := pamSvc.ExtendGrant(cancelledCtx, approver, "127.0.0.1", approved.ID, 10, "extend"); err == nil {
		t.Fatalf("expected ExtendGrant to fail closed on cancelled context")
	}
	if _, _, err := pamSvc.ValidateActiveGrant(cancelledCtx, approved.ID, operator.ID); err == nil {
		t.Fatalf("expected ValidateActiveGrant to fail closed on cancelled context")
	}
	ver := pamSvc.VerifyCLITicket(cancelledCtx, pam.CLITicketVerifyInput{
		TicketID:  ticket.TicketID,
		GrantID:   ticket.GrantID,
		TargetID:  ticket.TargetID,
		Principal: ticket.Principal,
		ExpiresAt: ticket.ExpiresAt,
		Signature: ticket.Signature,
	}, "127.0.0.1")
	if ver.Valid {
		t.Fatalf("expected VerifyCLITicket to fail closed on cancelled context")
	}
}

func TestRequestRuneMinimumsApprovalRechecksAndIPv6CLITicket(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "edge-batch233.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour}, auditLog)
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "quokka-lantern-teapot")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	approver, err := authSvc.CreateLocalUser(ctx, "approver@acme.au", "Approver", auth.RoleApprover, "quokka-tidepool-teapot")
	if err != nil {
		t.Fatalf("create approver: %v", err)
	}
	operator, err := authSvc.CreateLocalUser(ctx, "alice@acme.au", "Alice", auth.RoleOperator, "quokka-saltbush-teapot")
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	sydLoc, _ := time.LoadLocation("Australia/Sydney")
	nowClock := time.Date(2026, time.December, 28, 10, 0, 0, 0, sydLoc) // Monday 10:00 AEDT
	pamSvc.SetClock(func() time.Time { return nowClock.UTC() })

	reqApp := true
	allowBG := true
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:              "syd-k8s-ipv6",
		Protocol:          pam.ProtocolKubernetes,
		Hostname:          "2001:db8::42",
		Port:              6443,
		Environment:       pam.EnvProduction,
		EAMTier:           1,
		RequireApproval:   &reqApp,
		ApprovalsRequired: 1,
		AllowBreakGlass:   &allowBG,
		AllowedPrincipals: "alice@acme.au",
		AllowedDays:       "Mon",
		WindowStart:       "08:00",
		WindowEnd:         "18:00",
		WindowTimezone:    "Australia/Sydney",
	})
	if err != nil {
		t.Fatalf("create ipv6 k8s target: %v", err)
	}

	// 1. Multi-byte emoji strings (<5 / <12 runes despite >12 bytes) must be rejected cleanly.
	if _, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "🔥🔥", // 2 runes, 8 UTF-8 bytes
	}); err == nil {
		t.Fatalf("expected 2-rune emoji reason to be rejected by CreateRequest")
	}
	if _, err := pamSvc.InvokeBreakGlass(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-EMOJI",
		Reason:          "🔥🔥🔥🔥", // 4 runes, 16 UTF-8 bytes
	}); err == nil {
		t.Fatalf("expected 4-rune emoji justification to be rejected by InvokeBreakGlass")
	}
	bgReq, err := pamSvc.InvokeBreakGlass(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-OK",
		Reason:          "Production outage requiring immediate break-glass",
	})
	if err != nil {
		t.Fatalf("valid break-glass failed: %v", err)
	}
	if _, err := pamSvc.ReviewBreakGlass(ctx, approver, "127.0.0.1", bgReq.ID, "🔥🔥"); err == nil {
		t.Fatalf("expected 2-rune emoji review note to be rejected by ReviewBreakGlass")
	}

	// 2. Submit valid pending request, then narrow AllowedPrincipals -> ApproveRequest must reject!
	req1, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 20,
		Reason:          "Inspect Kubernetes ingress controller logs",
	})
	if err != nil {
		t.Fatalf("create req1: %v", err)
	}
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:              tgt.Name,
		Protocol:          pam.ProtocolKubernetes,
		Hostname:          tgt.Hostname,
		Port:              tgt.Port,
		Environment:       pam.EnvProduction,
		EAMTier:           1,
		RequireApproval:   &reqApp,
		ApprovalsRequired: 1,
		AllowBreakGlass:   &allowBG,
		AllowedPrincipals: "bob@acme.au",
		AllowedDays:       "Mon",
		WindowStart:       "08:00",
		WindowEnd:         "18:00",
		WindowTimezone:    "Australia/Sydney",
	}); err != nil {
		t.Fatalf("narrow AllowedPrincipals: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req1.ID, "Attempt stale approval"); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("expected ApproveRequest ErrPrincipalNotAllowed after allowlist narrowed, got %v", err)
	}

	// Restore Alice to AllowedPrincipals, then advance clock past 18:00 AEDT -> late approval must reject!
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:              tgt.Name,
		Protocol:          pam.ProtocolKubernetes,
		Hostname:          tgt.Hostname,
		Port:              tgt.Port,
		Environment:       pam.EnvProduction,
		EAMTier:           1,
		RequireApproval:   &reqApp,
		ApprovalsRequired: 1,
		AllowBreakGlass:   &allowBG,
		AllowedPrincipals: "alice@acme.au",
		AllowedDays:       "Mon",
		WindowStart:       "08:00",
		WindowEnd:         "18:00",
		WindowTimezone:    "Australia/Sydney",
	}); err != nil {
		t.Fatalf("restore AllowedPrincipals: %v", err)
	}
	nowClock = time.Date(2026, time.December, 28, 19, 30, 0, 0, sydLoc) // Monday 19:30 AEDT (outside window)
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req1.ID, "Late approval after hours"); !errors.Is(err, pam.ErrOutsideAccessWindow) {
		t.Fatalf("expected ApproveRequest ErrOutsideAccessWindow on late approval, got %v", err)
	}

	// 3. Back inside window -> approve, issue IPv6 CLI ticket (bracketed host), verify, then switch protocol -> VerifyCLITicket denies!
	nowClock = time.Date(2026, time.December, 28, 11, 0, 0, 0, sydLoc)
	if _, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req1.ID, "Approved inside window"); err != nil {
		t.Fatalf("approve req1 inside window: %v", err)
	}
	ticket, err := pamSvc.IssueCLITicket(ctx, operator, "127.0.0.1", req1.ID)
	if err != nil {
		t.Fatalf("issue ipv6 cli ticket: %v", err)
	}
	if !strings.Contains(ticket.Command, "https://[2001:db8::42]:6443") {
		t.Fatalf("expected bracketed IPv6 Kubernetes server URL in ticket command, got %q", ticket.Command)
	}
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", tgt.ID, pam.TargetInput{
		Name:              tgt.Name,
		Protocol:          pam.ProtocolSSH,
		Hostname:          tgt.Hostname,
		Port:              22,
		Environment:       pam.EnvProduction,
		EAMTier:           1,
		RequireApproval:   &reqApp,
		ApprovalsRequired: 1,
		AllowedPrincipals: "alice@acme.au",
		AllowedDays:       "Mon",
		WindowStart:       "08:00",
		WindowEnd:         "18:00",
		WindowTimezone:    "Australia/Sydney",
	}); err != nil {
		t.Fatalf("switch target protocol to ssh: %v", err)
	}
	verAfterSwitch := pamSvc.VerifyCLITicket(ctx, pam.CLITicketVerifyInput{
		TicketID:  ticket.TicketID,
		GrantID:   ticket.GrantID,
		TargetID:  ticket.TargetID,
		Principal: ticket.Principal,
		ExpiresAt: ticket.ExpiresAt,
		Signature: ticket.Signature,
	}, "127.0.0.1")
	if verAfterSwitch.Valid || !strings.Contains(verAfterSwitch.Reason, "revoked") {
		t.Fatalf("expected VerifyCLITicket to deny after target switched to ssh, got %+v", verAfterSwitch)
	}
}
