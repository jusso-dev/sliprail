package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Each test states what should happen, so a failure shows the fault.

type rightsEnv struct {
	st    *store.Store
	svc   *Service
	log   *audit.Logger
	admin *User
}

const rightsPassword = "Correct-Horse-7-Battery"

func newRightsEnv(t *testing.T) rightsEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "rights.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := audit.NewLogger(st, nil)
	e := rightsEnv{st: st, log: log, svc: NewService(st, &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, VaultKey: make([]byte, 32)}, log)}
	if e.admin, err = e.svc.CreateLocalUser(context.Background(), "admin@acme.au", "Admin", RoleAdmin, rightsPassword); err != nil {
		t.Fatal(err)
	}
	return e
}

// Someone takes over an auditor's account and makes a token. An administrator resets the password and signs the
// account out everywhere.
func TestPasswordResetEndsAPITokens(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleAuditor, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := e.svc.CreateAPIToken(ctx, dave, "203.0.113.66", "siem", []string{ScopeAuditRead, ScopeSessionsRead}, 365)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResetLocalPassword(ctx, e.admin, "", dave.ID, "Another-Horse-9-Staple"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RevokeUserSessions(ctx, e.admin, "", dave.ID); err != nil {
		t.Fatal(err)
	}
	if _, scopes, err := e.svc.AuthenticateAPIToken(ctx, raw); err == nil {
		t.Errorf("a token made before the reset still works, with %v", scopes)
	}
	events, err := e.log.Query(ctx, audit.QueryFilter{Action: "user.password_reset", Limit: 1}, false)
	if err != nil || len(events) != 1 || events[0].Details["tokens_revoked"] != float64(1) {
		t.Errorf("the log does not say that a token was revoked: %+v, %v", events[0].Details, err)
	}
}

func TestMFAResetEndsSignIns(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleAuditor, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	_, token, _, err := e.svc.AuthenticateLocal(ctx, dave.Email, rightsPassword, "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DisableTOTP(ctx, e.admin, "", dave.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AuthenticateSession(ctx, token); err == nil {
		t.Error("a sign-in from before the MFA reset still works")
	}
}

// Five wrong codes lock an account. Someone who has the password sends many guesses at the same moment.
func TestLockoutHoldsForGuessesAtTheSameTime(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleOperator, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	enrolment, err := e.svc.BeginTOTPEnrolment(ctx, dave)
	if err != nil {
		t.Fatal(err)
	}
	code, err := ComputeTOTP(enrolment.Secret, time.Now().Unix()/totpPeriodSeconds-1)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmTOTPEnrolment(ctx, dave, "10.0.0.1", code); err != nil {
		t.Fatal(err)
	}
	wrong := func() string { // a real six-digit guess that is not one of the codes that work now
		valid := map[string]bool{}
		for step := time.Now().Unix()/totpPeriodSeconds - 2; len(valid) < 6; step++ {
			c, err := ComputeTOTP(enrolment.Secret, step)
			if err != nil {
				t.Fatal(err)
			}
			valid[c] = true
		}
		for n := 123456; ; n++ {
			if c := fmt.Sprint(n); !valid[c] {
				return c
			}
		}
	}()
	const guesses = 14
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		checked int
		start   = make(chan struct{})
	)
	for range guesses {
		wg.Go(func() {
			<-start
			if ok, _ := e.svc.CheckLoginRateLimit(ctx, dave.Email, "203.0.113.66"); !ok {
				return
			}
			_, _, _, err := e.svc.AuthenticateLocalWithTOTP(ctx, dave.Email, rightsPassword, wrong, "203.0.113.66", "test")
			if errors.Is(err, ErrInvalidMFACode) {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	if checked > persistentLockoutThreshold {
		t.Errorf("%d of %d codes were checked, but the limit is %d", checked, guesses, persistentLockoutThreshold)
	}
}

// The proxy adds the real address to X-Forwarded-For and passes on other headers as they are, which is what most
// proxies do unless told otherwise. The client sends an X-Real-IP of its own.
func TestClientCannotChooseItsAddress(t *testing.T) {
	var got string
	h := TrustProxyMiddlewareWithCIDRs(true, []string{"127.0.0.1/32"})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = ClientIP(r) }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-For", "203.0.113.66")
	r.Header.Set("X-Real-IP", "10.0.0.5")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "203.0.113.66" {
		t.Errorf("the client chose its own address: %s", got)
	}
}

// Lists of people hold email addresses and domains, so a new address can put someone on a list.
func TestNewEmailAddressIsLogged(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	for _, email := range []string{"dana@contractor.example", "dana@sre.acme.au"} {
		if _, _, _, err := e.svc.UpsertOIDCUser(ctx, OIDCIdentity{Subject: "sub-dana", Email: email, Role: RoleOperator}, "10.0.0.9", "test"); err != nil {
			t.Fatal(err)
		}
	}
	events, err := e.log.Query(ctx, audit.QueryFilter{Action: "user.updated", Limit: 5}, false)
	if err != nil || len(events) == 0 {
		t.Errorf("the address changed from another domain without an event (%v)", err)
	}
}

// An administrator takes away a role in Sliprail. The identity provider still sends the old group.
func TestRoleTakenAwayStaysAway(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	id := OIDCIdentity{Subject: "sub-bob", Email: "bob@acme.au", Role: RoleApprover, Groups: []string{"pam-approvers"}}
	bob, _, _, err := e.svc.UpsertOIDCUser(ctx, id, "10.0.0.9", "test")
	if err != nil {
		t.Fatal(err)
	}
	role := RoleOperator
	if _, err := e.svc.UpdateUser(ctx, e.admin, "", bob.ID, &role, nil); err != nil {
		return // refused, which would also be right: the change must then be made at the identity provider
	}
	bob, _, _, err = e.svc.UpsertOIDCUser(ctx, id, "10.0.0.9", "test")
	if err == nil && bob.Role != RoleOperator {
		t.Errorf("Sliprail accepted the change of role, and signing in again undid it: %s", bob.Role)
	}
}
