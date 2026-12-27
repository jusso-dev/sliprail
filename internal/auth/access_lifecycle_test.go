package auth

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

const lifecyclePassword = "ValidPassword#123!"

type lifecycleEnv struct {
	*testing.T
	svc   *Service
	audit *audit.Logger
	st    *store.Store
}

func newLifecycleEnv(t *testing.T, mutate func(*config.Config)) *lifecycleEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{
		BaseURL:                "http://localhost:8080",
		AuthMode:               config.AuthModeLocal,
		SessionTTL:             time.Hour,
		AccessInactivityDays:   45,
		AccessRevalidationDays: 365,
	}
	if mutate != nil {
		mutate(cfg)
	}
	auditLog := audit.NewLogger(st, nil)
	return &lifecycleEnv{T: t, svc: NewService(st, cfg, auditLog), audit: auditLog, st: st}
}

func (e *lifecycleEnv) user(email string, role Role) *User {
	e.Helper()
	u, err := e.svc.CreateLocalUser(context.Background(), email, "Test "+string(role), role, lifecyclePassword)
	if err != nil {
		e.Fatalf("create %s: %v", email, err)
	}
	return u
}

// age backdates an account. Negative loginDays means the account has never signed in.
func (e *lifecycleEnv) age(u *User, createdDays, loginDays int) {
	e.Helper()
	at := func(days int) string {
		return store.FormatTime(time.Now().UTC().AddDate(0, 0, -days).Add(-time.Minute))
	}
	login := ""
	if loginDays >= 0 {
		login = at(loginDays)
	}
	if _, err := e.st.DB().Exec(`UPDATE users SET created_at = ?, last_login_at = ? WHERE id = ?`, at(createdDays), login, u.ID); err != nil {
		e.Fatalf("backdate %s: %v", u.Email, err)
	}
}

func (e *lifecycleEnv) reload(u *User) *User {
	e.Helper()
	got, err := e.svc.GetUserByID(context.Background(), u.ID)
	if err != nil {
		e.Fatalf("reload %s: %v", u.Email, err)
	}
	return got
}

func (e *lifecycleEnv) review(u *User) AccessReview {
	e.Helper()
	report, err := e.svc.ReviewAccess(context.Background())
	if err != nil {
		e.Fatalf("review access: %v", err)
	}
	for _, r := range report.Reviews {
		if r.UserID == u.ID {
			return r
		}
	}
	e.Fatalf("%s missing from access review", u.Email)
	return AccessReview{}
}

func (e *lifecycleEnv) signIn(u *User) error {
	_, _, _, err := e.svc.AuthenticateLocal(context.Background(), u.Email, lifecyclePassword, "10.0.0.5", "test")
	return err
}

func TestAccessReviewStatesFollowBothLimits(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	for _, tc := range []struct {
		name        string
		created     int
		login       int
		wantState   AccessReviewState
		wantOverdue DisabledReason
	}{
		{"active", 100, 1, AccessCurrent, ""},
		{"never signed in but new", 5, -1, AccessCurrent, ""},
		{"thirty days idle", 100, 30, AccessCurrent, ""},
		{"inside inactivity warning", 100, 31, AccessDueSoon, ""},
		{"day before inactivity limit", 100, 44, AccessDueSoon, ""},
		{"at inactivity limit", 100, 45, AccessOverdue, DisabledForInactivity},
		{"never signed in and old", 60, -1, AccessOverdue, DisabledForInactivity},
		{"inside revalidation warning", 340, 1, AccessDueSoon, ""},
		{"past revalidation limit", 366, 1, AccessOverdue, DisabledRevalidationOverdue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := e.user(strings.ReplaceAll(tc.name, " ", ".")+"@acme.au", RoleOperator)
			e.age(u, tc.created, tc.login)
			got := e.review(u)
			if got.State != tc.wantState || got.OverdueFor != tc.wantOverdue {
				t.Fatalf("state=%s overdue_for=%q, want %s/%q (%+v)", got.State, got.OverdueFor, tc.wantState, tc.wantOverdue, got)
			}
		})
	}
}

func TestEnforceAccessPolicySuspendsLapsedAccounts(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	admin := e.user("admin@acme.au", RoleAdmin)
	idle := e.user("idle@acme.au", RoleOperator)
	unreviewed := e.user("unreviewed@acme.au", RoleApprover)
	active := e.user("active@acme.au", RoleOperator)
	if err := e.signIn(idle); err != nil {
		t.Fatalf("sign in idle user: %v", err)
	}
	e.age(idle, 100, 45)
	e.age(unreviewed, 366, 1)
	e.age(active, 100, 1)

	offboarded := map[string]string{}
	e.svc.SetOnUserDisabled(func(_ context.Context, userID, _, reason string) { offboarded[userID] = reason })

	suspended, err := e.svc.EnforceAccessPolicy(ctx)
	if err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if len(suspended) != 2 {
		t.Fatalf("expected 2 suspensions, got %+v", suspended)
	}
	for u, want := range map[*User]DisabledReason{idle: DisabledForInactivity, unreviewed: DisabledRevalidationOverdue} {
		if got := e.reload(u); got.Enabled || got.DisabledReason != want {
			t.Fatalf("%s: enabled=%v reason=%q, want disabled for %q", u.Email, got.Enabled, got.DisabledReason, want)
		}
		if offboarded[u.ID] == "" {
			t.Fatalf("%s: offboarding hook did not run, so grants and live sessions would survive", u.Email)
		}
	}
	for _, u := range []*User{admin, active} {
		if !e.reload(u).Enabled {
			t.Fatalf("%s should stay enabled", u.Email)
		}
	}
	var sessions int
	if err := e.st.DB().QueryRow(`SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?`, idle.ID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("expected browser sessions revoked, got %d (err=%v)", sessions, err)
	}

	events, err := e.audit.Query(ctx, audit.QueryFilter{Action: "user.access_suspended", Limit: 10}, false)
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 user.access_suspended events, got %d (err=%v)", len(events), err)
	}
	again, err := e.svc.EnforceAccessPolicy(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("second sweep must do nothing, got %+v (err=%v)", again, err)
	}
	if err := e.signIn(idle); !errors.Is(err, ErrAccessSuspended) || !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("expected suspended sign-in refusal, got %v", err)
	}
}

func TestLapsedAccountCannotSignInToResetItsOwnClock(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	e.user("admin@acme.au", RoleAdmin)
	idle := e.user("idle@acme.au", RoleOperator)
	e.age(idle, 100, 50)

	if err := e.signIn(idle); !errors.Is(err, ErrAccessSuspended) {
		t.Fatalf("expected sign-in to be refused before any sweep ran, got %v", err)
	}
	if got := e.reload(idle); got.Enabled || got.DisabledReason != DisabledForInactivity {
		t.Fatalf("expected suspension at sign-in, got %+v", got)
	}
}

func TestLapsedOIDCAccountIsRefusedAndStaysSuspended(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	e.user("admin@acme.au", RoleAdmin)
	id := OIDCIdentity{Subject: "sub-1", TenantID: "tenant-syd", Email: "oidc@acme.au", DisplayName: "OIDC User", Role: RoleOperator}
	u, _, _, err := e.svc.UpsertOIDCUser(ctx, id, "10.0.0.5", "test")
	if err != nil {
		t.Fatalf("provision OIDC user: %v", err)
	}
	e.age(u, 100, 50)
	for attempt := 1; attempt <= 2; attempt++ {
		if _, _, _, err := e.svc.UpsertOIDCUser(ctx, id, "10.0.0.5", "test"); !errors.Is(err, ErrAccessSuspended) {
			t.Fatalf("attempt %d: expected lapsed OIDC sign-in refused, got %v", attempt, err)
		}
	}
}

func TestLastEnabledAdministratorIsNeverSuspended(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	older := e.user("older@acme.au", RoleAdmin)
	newer := e.user("newer@acme.au", RoleAdmin)
	e.age(older, 200, 90)
	e.age(newer, 200, 50)

	if _, err := e.svc.EnforceAccessPolicy(context.Background()); err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if e.reload(older).Enabled {
		t.Fatalf("the longest-idle administrator should be suspended")
	}
	if !e.reload(newer).Enabled {
		t.Fatalf("the most recently active administrator must stay enabled")
	}
	if got := e.review(newer); got.State != AccessOverdue || !got.SoleAdmin {
		t.Fatalf("the exempt administrator must stay visible as overdue, got %+v", got)
	}
	if err := e.signIn(newer); err != nil {
		t.Fatalf("the exempt administrator must be able to sign in: %v", err)
	}
}

func TestRevalidateAccessRestoresSuspendedAccounts(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	admin := e.user("admin@acme.au", RoleAdmin)
	idle := e.user("idle@acme.au", RoleOperator)
	current := e.user("current@acme.au", RoleOperator)
	e.age(idle, 400, 60)
	if _, err := e.svc.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce: %v", err)
	}

	users, err := e.svc.RevalidateAccess(ctx, admin, "10.0.0.1", []string{idle.ID, current.ID, idle.ID}, "Q4 access review, still on call roster")
	if err != nil {
		t.Fatalf("revalidate: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected duplicate IDs collapsed to 2 users, got %d", len(users))
	}
	got := e.reload(idle)
	if !got.Enabled || got.DisabledReason != "" || got.AccessValidatedBy != admin.Email {
		t.Fatalf("expected restored account with reviewer recorded, got %+v", got)
	}
	if r := e.review(idle); r.State != AccessCurrent {
		t.Fatalf("expected both clocks restarted, got %+v", r)
	}
	if suspended, err := e.svc.EnforceAccessPolicy(ctx); err != nil || len(suspended) != 0 {
		t.Fatalf("a revalidated account must survive the next sweep, got %+v (err=%v)", suspended, err)
	}
	if err := e.signIn(idle); err != nil {
		t.Fatalf("restored account must be able to sign in: %v", err)
	}
	events, err := e.audit.Query(ctx, audit.QueryFilter{Action: "user.access_revalidated", Limit: 10}, false)
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 user.access_revalidated events, got %d (err=%v)", len(events), err)
	}
}

func TestRevalidateAccessRefusals(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	admin := e.user("admin@acme.au", RoleAdmin)
	auditor := e.user("auditor@acme.au", RoleAuditor)
	op := e.user("op@acme.au", RoleOperator)
	offboarded := e.user("offboarded@acme.au", RoleOperator)
	off := false
	if _, err := e.svc.UpdateUser(ctx, admin, "10.0.0.1", offboarded.ID, nil, &off); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	const note = "Quarterly access review"
	for name, tc := range map[string]struct {
		actor *User
		ids   []string
		note  string
		want  string
	}{
		"non-admin":           {auditor, []string{op.ID}, note, "administrator privileges"},
		"own access":          {admin, []string{op.ID, admin.ID}, note, "another administrator"},
		"short note":          {admin, []string{op.ID}, "ok", "note must be between"},
		"control characters":  {admin, []string{op.ID}, "Quarterly review\x00", "control characters"},
		"no accounts":         {admin, nil, note, "select between"},
		"unknown account":     {admin, []string{op.ID, "missing"}, note, "user not found"},
		"offboarded by admin": {admin, []string{op.ID, offboarded.ID}, note, "disabled by an administrator"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := e.svc.RevalidateAccess(ctx, tc.actor, "10.0.0.1", tc.ids, tc.note); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
	if got := e.reload(op); got.AccessValidatedAt != "" {
		t.Fatalf("a refused batch must not revalidate its valid members, got %+v", got)
	}
	if e.reload(offboarded).Enabled {
		t.Fatalf("an offboarded account must stay disabled")
	}
}

func TestReEnablingAccountRestartsAccessClocks(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	admin := e.user("admin@acme.au", RoleAdmin)
	op := e.user("op@acme.au", RoleOperator)
	e.age(op, 400, 100)
	if _, err := e.svc.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce: %v", err)
	}
	on := true
	u, err := e.svc.UpdateUser(ctx, admin, "10.0.0.1", op.ID, nil, &on)
	if err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if !u.Enabled || u.DisabledReason != "" || u.AccessValidatedBy != admin.Email {
		t.Fatalf("expected re-enable to record validation, got %+v", u)
	}
	if err := e.signIn(op); err != nil {
		t.Fatalf("re-enabled account must be able to sign in: %v", err)
	}
}

func TestAccessPolicyOptOutsAndDemoPersonas(t *testing.T) {
	ctx := context.Background()

	off := newLifecycleEnv(t, func(c *config.Config) { c.AccessInactivityDays, c.AccessRevalidationDays = 0, 0 })
	off.user("admin@acme.au", RoleAdmin)
	old := off.user("old@acme.au", RoleOperator)
	off.age(old, 1000, 900)
	if suspended, err := off.svc.EnforceAccessPolicy(ctx); err != nil || len(suspended) != 0 {
		t.Fatalf("limits set to 0 must not suspend anyone, got %+v (err=%v)", suspended, err)
	}

	demo := newLifecycleEnv(t, func(c *config.Config) { c.DemoMode = true })
	if err := demo.svc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	alice, _, err := demo.svc.findUserByEmail(ctx, "alice.operator@acme.demo")
	if err != nil {
		t.Fatalf("find demo persona: %v", err)
	}
	demo.age(alice, 400, 100)
	if suspended, err := demo.svc.EnforceAccessPolicy(ctx); err != nil || len(suspended) != 0 {
		t.Fatalf("demo personas must stay usable, got %+v (err=%v)", suspended, err)
	}
	if _, _, _, err := demo.svc.AuthenticateDemoPersona(ctx, alice.Email, "10.0.0.5", "test"); err != nil {
		t.Fatalf("idle demo persona sign-in: %v", err)
	}
}

func TestDisablingASuspendedAccountMakesItPermanent(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	admin := e.user("admin@acme.au", RoleAdmin)
	leaver := e.user("leaver@acme.au", RoleOperator)
	e.age(leaver, 200, 60)
	if _, err := e.svc.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce: %v", err)
	}
	off := false
	if _, err := e.svc.UpdateUser(ctx, admin, "10.0.0.1", leaver.ID, nil, &off); err != nil {
		t.Fatalf("offboard a suspended account: %v", err)
	}
	if got := e.reload(leaver); got.DisabledReason != DisabledByAdministrator {
		t.Fatalf("the administrator's decision was not recorded: %+v", got)
	}
	if _, err := e.svc.RevalidateAccess(ctx, admin, "10.0.0.1", []string{leaver.ID}, "Quarterly bulk review"); err == nil || e.reload(leaver).Enabled {
		t.Fatalf("a bulk revalidation revived an offboarded account (err=%v)", err)
	}
}

func TestAnAdministratorWhoNeverSignedInDoesNotReplaceAWorkingOne(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	first := e.user("first@acme.au", RoleAdmin)
	e.age(first, 400, 1)
	second := e.user("second@acme.au", RoleAdmin)

	if _, err := e.svc.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if !e.reload(first).Enabled {
		t.Fatalf("the only administrator who can sign in was suspended")
	}
	if err := e.signIn(second); err != nil {
		t.Fatalf("second administrator sign-in: %v", err)
	}
	if _, err := e.svc.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if e.reload(first).Enabled {
		t.Fatalf("once another administrator is working, the overdue one must be suspended")
	}
}

func TestReviewReportsBothLimitsAndTheRealLastSignIn(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	sole := e.user("sole@acme.au", RoleAdmin)
	e.age(sole, 500, 60)
	if r := e.review(sole); !r.InactivityOverdue || !r.RevalidationOverdue {
		t.Fatalf("both limits have passed, got %+v", r)
	}

	reviewer := e.user("reviewer@acme.au", RoleAdmin)
	dormant := e.user("dormant@acme.au", RoleOperator)
	e.age(dormant, 300, 200)
	if _, err := e.svc.RevalidateAccess(ctx, reviewer, "10.0.0.1", []string{dormant.ID}, "Needed for disaster recovery"); err != nil {
		t.Fatalf("revalidate: %v", err)
	}
	if r := e.review(dormant); r.State != AccessCurrent || r.InactiveDays != 200 || r.LastSignInAt != e.reload(dormant).LastLoginAt {
		t.Fatalf("revalidation must not hide how long the account has been unused, got %+v", r)
	}
}
