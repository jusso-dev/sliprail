package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/notify"
)

// Somebody without an account sends a wrong gateway secret again and again. Each one is logged and is a HIGH alert. Teams works, and takes
// 100 ms for each. Then somebody uses emergency access, and security must hear about it, or the log must say that they did not.
func TestStrangerCannotHideTheAlertAboutEmergencyAccess(t *testing.T) {
	srv, _ := setupTestServer(t)
	srv.Cfg.RDPGatewaySecret = "a-shared-secret-of-a-gateway"
	var told atomic.Bool
	teams := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		if r.Header.Get("X-Sliprail-Event") == "access.break_glass_invoked" {
			told.Store(true)
		}
	}))
	defer teams.Close()
	d := notify.NewDispatcher(notify.Config{Endpoint: teams.URL, ShutdownTimeout: time.Minute}, srv.Audit)
	srv.Audit.AddListener(d.HandleAuditEvent)

	const requests = 600
	start := time.Now()
	for range requests {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-tickets/verify", strings.NewReader("{}"))
		req.RemoteAddr = "203.0.113.66:4000"
		req.Header.Set("X-Sliprail-Gateway-Secret", "wrong")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("got %d", rec.Code)
		}
	}
	took := time.Since(start).Round(time.Millisecond)
	if _, err := srv.Audit.Record(context.Background(), audit.Entry{Action: "access.break_glass_invoked", Severity: "critical", ActorEmail: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	d.Close() // sends all that is waiting
	logged, err := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "cli.ticket_verify_denied", Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "notify.webhook_failed", Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(logged) > 5 {
		t.Errorf("one address sent %d wrong secrets in %v, and all %d are in the audit log", requests, took, len(logged))
	}
	if !told.Load() && len(lost) == 0 {
		t.Errorf("Teams never got the alert about emergency access, and the audit log does not say so: %d sent, %d dropped", d.Status().SentCount, d.Status().DroppedCount)
	}
}

// An account is locked, and the server was restarted, or the five wrong passwords are older than 15 minutes. One address
// goes on.
func TestStrangerCannotFillTheLogWithALockedAccount(t *testing.T) {
	srv, st := setupTestServer(t)
	if _, err := srv.Auth.CreateLocalUser(context.Background(), "victim@acme.demo", "Victim", auth.RoleOperator, "CorrectPass!2026"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE users SET failed_login_count = 5, locked_until = ? WHERE email = 'victim@acme.demo'`, time.Now().UTC().Add(10*time.Minute).Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatal(err)
	}
	codes := map[int]int{}
	for range 300 {
		codes[doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{"email": "victim@acme.demo", "password": "x"}).Code]++
	}
	events, err := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "auth.account_locked_refused", Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) > 5 {
		t.Errorf("300 sign-ins from one address got %v, and %d of them are in the audit log, each with severity %s", codes, len(events), events[0].Severity)
	}
}

// Somebody calls the address for the answers of the identity provider again and again, without having signed in there.
func TestStrangerCannotFillTheLogWithSignInCallbacks(t *testing.T) {
	srv, _ := setupTestServer(t)
	srv.Auth.SetOIDCClient(auth.NewOIDCClient(config.OIDCConfig{Issuer: "http://127.0.0.1:1", ClientID: "x", RedirectURL: "http://127.0.0.1/api/v1/auth/oidc/callback"}, false, nil))
	for i := range 200 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?error=access_denied&error_description=no"+strconv.Itoa(i%3), nil)
		req.RemoteAddr = "203.0.113.66:4000"
		srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	srv.Audit.RecordCounted()
	events, err := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "auth.oidc_callback", Limit: 1000}, true)
	if err != nil || len(events) != 2 || events[1].Details["count"] != 199. || events[1].ClientIP != "203.0.113.66" {
		t.Fatalf("%d events for 200 calls, %v", len(events), err)
	}
}
