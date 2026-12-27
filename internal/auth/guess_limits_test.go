package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Someone takes over an administrator's account and makes a token. The owner recovers the account on the server.
func TestRecoveryEndsAPITokens(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	_, raw, err := e.svc.CreateAPIToken(ctx, e.admin, "203.0.113.66", "siem", []string{ScopeAuditRead, ScopeSessionsRead}, 365)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecoverAdmin(ctx, e.admin.Email, "Another-Horse-9-Staple", true); err != nil {
		t.Fatal(err)
	}
	if _, scopes, err := e.svc.AuthenticateAPIToken(ctx, raw); err == nil {
		t.Errorf("a token made before the recovery still works, with %v", scopes)
	}
}

func atOnce(n int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() { <-start; fn(i) })
	}
	close(start)
	wg.Wait()
}

// Someone with a stolen cookie guesses the password where people change their own, with many guesses at the same moment.
func TestLockoutHoldsWhenChangingAPassword(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleApprover, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	var checked atomic.Int32
	atOnce(40, func(i int) {
		if ok, _ := e.svc.CheckLoginRateLimit(ctx, dave.Email, "203.0.113.66"); !ok {
			return // the handler does this first
		}
		if _, err := e.svc.ChangeOwnPassword(ctx, dave, "203.0.113.66", "", fmt.Sprintf("Wrong-Horse-%d-Battery", i), "Another-Horse-9-Staple", false); errors.Is(err, ErrInvalidCurrentPassword) {
			checked.Add(1)
		}
	})
	if n := checked.Load(); n > persistentLockoutThreshold {
		t.Errorf("%d of 40 passwords were checked, but the limit is %d", n, persistentLockoutThreshold)
	}
}

// One address sends many wrong sign-ins at the same moment. Those above the limit must be refused, not checked,
// because everyone else waits for the same four places.
func TestFloodOfSignInsDoesNotHoldUpOthers(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	began := time.Now()
	if _, _, _, err := e.svc.AuthenticateLocal(ctx, e.admin.Email, rightsPassword, "10.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	alone := time.Since(began)
	const flood = 3 * addressLimit
	var checked, let atomic.Int32
	var waited time.Duration
	atOnce(flood+1, func(i int) {
		if i == flood {
			for let.Load() < flood {
				time.Sleep(time.Millisecond)
			}
			began := time.Now()
			if _, _, _, err := e.svc.AuthenticateLocal(ctx, e.admin.Email, rightsPassword, "10.0.0.1", "test"); err != nil {
				t.Error(err)
			}
			waited = time.Since(began)
			return
		}
		email := fmt.Sprintf("nobody%d@acme.au", i)
		ok, _ := e.svc.CheckLoginRateLimit(ctx, email, "203.0.113.66")
		let.Add(1)
		if !ok {
			return
		}
		if _, _, _, err := e.svc.AuthenticateLocal(ctx, email, "wrong", "203.0.113.66", "test"); errors.Is(err, ErrInvalidCredentials) {
			checked.Add(1)
		}
	})
	t.Logf("signing in took %v alone and %v during the flood", alone, waited)
	if n := checked.Load(); n > addressLimit+int32(cap(hashing)) {
		t.Errorf("%d of %d passwords from one address were checked, although the limit is %d, and a right one took %v instead of %v", n, flood, addressLimit, waited, alone)
	}
}

// A proxy that sets only X-Real-IP passes on the X-Forwarded-For that the client made up. Sliprail cannot know which of
// the two is right, so it tells the administrator, but not each time.
func TestTwoClientAddressesAreReported(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	addressWarning.Store(0)
	h := TrustProxyMiddlewareWithCIDRs(true, []string{"127.0.0.1/32", "10.1.0.4/32"})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	send := func(forwarded, real string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Forwarded-For", forwarded)
		r.Header.Set("X-Real-IP", real)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	send("203.0.113.66", "203.0.113.66")
	send("203.0.113.66, 10.1.0.4", "10.1.0.4") // through a gateway that is trusted too
	if out.Len() > 0 {
		t.Errorf("nothing is wrong, but it says %s", &out)
	}
	send("10.0.0.5", "203.0.113.66")
	send("10.0.0.6", "203.0.113.66")
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "10.0.0.5") || !strings.Contains(got, "203.0.113.66") {
		t.Errorf("want one warning with both addresses, got %q", got)
	}
}

// The same for the code that turns off MFA.
func TestLockoutHoldsWhenTurningOffMFA(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleApprover, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	enrolment, err := e.svc.BeginTOTPEnrolment(ctx, dave)
	if err != nil {
		t.Fatal(err)
	}
	code, err := ComputeTOTP(enrolment.Secret, time.Now().Unix()/totpPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmTOTPEnrolment(ctx, dave, "10.0.0.1", code); err != nil {
		t.Fatal(err)
	}
	var checked atomic.Int32
	atOnce(200, func(int) {
		if ok, _ := e.svc.CheckLoginRateLimit(ctx, dave.Email, "203.0.113.66"); !ok {
			return // the handler does this first
		}
		err := e.svc.DisableTOTP(ctx, dave, "203.0.113.66", "", "not-it")
		var limited *RateLimitedError
		if errors.Is(err, ErrInvalidMFACode) {
			checked.Add(1)
		} else if !errors.As(err, &limited) {
			t.Errorf("unexpected: %v", err)
		}
	})
	t.Logf("%d codes were checked", checked.Load())
	if n := checked.Load(); n > persistentLockoutThreshold {
		t.Errorf("%d of 200 codes were checked, but the limit is %d", n, persistentLockoutThreshold)
	}
}

// Someone changes their own password. Tokens that they made can feed a SIEM, so they learn about them, and can choose.
func TestOwnPasswordChangeAndAPITokens(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	_, raw, err := e.svc.CreateAPIToken(ctx, e.admin, "203.0.113.66", "siem", []string{ScopeAuditRead}, 365)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.ChangeOwnPassword(ctx, e.admin, "10.0.0.1", "", rightsPassword, "Another-Horse-9-Staple", false)
	if err != nil || got.TokensLeft != 1 || got.TokensRevoked != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, _, err := e.svc.AuthenticateAPIToken(ctx, raw); err != nil {
		t.Errorf("the token should still work: %v", err)
	}
	if got, err = e.svc.ChangeOwnPassword(ctx, e.admin, "10.0.0.1", "", "Another-Horse-9-Staple", rightsPassword, true); err != nil || got.TokensLeft != 0 || got.TokensRevoked != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, _, err := e.svc.AuthenticateAPIToken(ctx, raw); err == nil {
		t.Error("the token still works")
	}
}

// Someone closes the page while their sign-in waits for its turn.
func TestWaitingToCheckAPasswordEndsWithTheCaller(t *testing.T) {
	for range cap(hashing) {
		hashing <- struct{}{}
	}
	defer func() {
		for range cap(hashing) {
			<-hashing
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := waitToHash(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

// At 9 am, 15 people in one office each mistype their password once. The next person types it correctly.
func TestTyposOfOthersDoNotLockOutAnOffice(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	const office = "203.0.113.10"
	for i := range 15 {
		email := fmt.Sprintf("person%d@acme.au", i)
		if _, err := e.svc.CreateLocalUser(ctx, email, "Person", RoleOperator, rightsPassword); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := e.svc.AuthenticateLocal(ctx, email, "Corect-Horse-7-Battery", office, "test"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
		if _, _, _, err := e.svc.AuthenticateLocal(ctx, email, rightsPassword, office, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if ok, wait := e.svc.CheckLoginRateLimit(ctx, e.admin.Email, office); !ok {
		t.Errorf("nobody else in the office can sign in for %v", wait.Round(time.Minute))
	}
}

// Someone with a stolen cookie guesses the password where people change their own. Setting up MFA with a secret of
// their own clears the count each time, so the limit of 5 does not hold.
func TestOwnMFASetupClearsTheCountOfWrongPasswords(t *testing.T) {
	e, ctx := newRightsEnv(t), context.Background()
	dave, err := e.svc.CreateLocalUser(ctx, "dave@acme.au", "Dave", RoleApprover, rightsPassword)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	guess := func() {
		for i := range persistentLockoutThreshold - 1 {
			ip := fmt.Sprintf("203.0.113.%d", checked%200)
			if _, err := e.svc.ChangeOwnPassword(ctx, dave, ip, "", fmt.Sprintf("Wrong-Horse-%d-Battery", i), "Another-Horse-9-Staple", false); errors.Is(err, ErrInvalidCurrentPassword) {
				checked++
			}
		}
	}
	guess()
	enrolment, err := e.svc.BeginTOTPEnrolment(ctx, dave)
	if err != nil {
		t.Fatal(err)
	}
	step := time.Now().Unix() / totpPeriodSeconds
	code, err := ComputeTOTP(enrolment.Secret, step)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmTOTPEnrolment(ctx, dave, "203.0.113.1", code); err != nil {
		t.Fatal(err)
	}
	guess()
	if code, err = ComputeTOTP(enrolment.Secret, step+1); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DisableTOTP(ctx, dave, "203.0.113.1", "", code); err != nil {
		t.Logf("turning MFA off again: %v", err)
	}
	guess()
	if checked > persistentLockoutThreshold {
		t.Errorf("%d passwords were checked within a minute, although the limit is %d in 15 minutes", checked, persistentLockoutThreshold)
	}
}
