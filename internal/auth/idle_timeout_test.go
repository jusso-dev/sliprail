package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

type idleEnv struct {
	*lifecycleEnv
	clock time.Time
	user  *User
	token string
}

func newIdleEnv(t *testing.T, timeout time.Duration) *idleEnv {
	t.Helper()
	e := &idleEnv{
		lifecycleEnv: newLifecycleEnv(t, func(c *config.Config) {
			c.ConsoleIdleTimeout = timeout
			c.SessionTTL = 8 * time.Hour
		}),
		clock: store.NowUTC(),
	}
	e.svc.now = func() time.Time { return e.clock }
	e.user = e.lifecycleEnv.user("op@acme.au", RoleOperator)
	_, token, _, err := e.svc.AuthenticateLocal(context.Background(), e.user.Email, lifecyclePassword, "10.0.0.5", "test")
	if err != nil {
		t.Fatalf("sign in: %v", err)
	}
	e.token = token
	return e
}

// request sends one authenticated request and returns its status.
func (e *idleEnv) request(background bool) int {
	e.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: e.token})
	if background {
		req.Header.Set(BackgroundRequestHeader, "true")
	}
	rec := httptest.NewRecorder()
	e.svc.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(rec, req)
	return rec.Code
}

func (e *idleEnv) wait(d time.Duration) { e.clock = e.clock.Add(d) }

func (e *idleEnv) idleEvents() int {
	e.Helper()
	events, err := e.audit.Query(context.Background(), audit.QueryFilter{Action: "auth.idle_signed_out", Limit: 10}, false)
	if err != nil {
		e.Fatalf("query idle events: %v", err)
	}
	return len(events)
}

func TestIdleSessionIsSignedOutOnTheServer(t *testing.T) {
	e := newIdleEnv(t, 15*time.Minute)
	e.wait(14 * time.Minute)
	if code := e.request(false); code != http.StatusOK {
		t.Fatalf("activity before the limit must be accepted, got %d", code)
	}
	e.wait(14 * time.Minute)
	if code := e.request(false); code != http.StatusOK {
		t.Fatalf("activity must restart the timeout, got %d", code)
	}
	e.wait(15 * time.Minute)
	if _, err := e.svc.AuthenticateSession(context.Background(), e.token); !errors.Is(err, ErrSessionIdle) || !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected an idle sign-out, got %v", err)
	}
	if code := e.request(false); code != http.StatusUnauthorized {
		t.Fatalf("a signed-out session must stay signed out, got %d", code)
	}
	if n := e.idleEvents(); n != 1 {
		t.Fatalf("expected one auth.idle_signed_out event, got %d", n)
	}
}

func TestBackgroundRefreshDoesNotKeepAnIdleSessionAlive(t *testing.T) {
	e := newIdleEnv(t, 15*time.Minute)
	for i := 0; i < 14; i++ {
		e.wait(time.Minute)
		if code := e.request(true); code != http.StatusOK {
			t.Fatalf("minute %d: background refresh should work until the limit, got %d", i+1, code)
		}
	}
	e.wait(time.Minute)
	if code := e.request(true); code != http.StatusUnauthorized {
		t.Fatalf("polling must not extend the session, got %d", code)
	}
}

func TestConcurrentRequestsLogOneIdleSignOut(t *testing.T) {
	e := newIdleEnv(t, 15*time.Minute)
	e.wait(time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = e.svc.AuthenticateSession(context.Background(), e.token)
		}()
	}
	wg.Wait()
	if n := e.idleEvents(); n != 1 {
		t.Fatalf("expected one event for one session, got %d", n)
	}
}

func TestIdleSessionsAreNotListedAsActive(t *testing.T) {
	ctx := context.Background()
	e := newIdleEnv(t, 15*time.Minute)
	activeCount := func() int {
		t.Helper()
		users, err := e.svc.ListUsers(ctx)
		if err != nil || len(users) != 1 {
			t.Fatalf("list users: %+v (err=%v)", users, err)
		}
		return users[0].ActiveAuthSessions
	}
	if n := activeCount(); n != 1 {
		t.Fatalf("expected 1 active session, got %d", n)
	}
	e.wait(16 * time.Minute)
	if n := activeCount(); n != 0 {
		t.Fatalf("an idle session must not count as active, got %d", n)
	}
	if sessions, err := e.svc.ListOwnSessions(ctx, e.user, e.token); err != nil || len(sessions) != 0 {
		t.Fatalf("an idle session must not be listed, got %+v (err=%v)", sessions, err)
	}
}

func TestIdleTimeoutCanBeTurnedOff(t *testing.T) {
	e := newIdleEnv(t, 0)
	e.wait(7 * time.Hour)
	if code := e.request(true); code != http.StatusOK {
		t.Fatalf("with the timeout off, only the total session limit applies, got %d", code)
	}
}
