package api_test

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

type oidc19 struct {
	*testing.T
	idp    *mockOIDCProvider
	srv    http.Handler
	ledger *audit.Logger
	people *auth.Service
	out    bytes.Buffer
}

func newOIDCRig(t *testing.T) *oidc19 {
	t.Helper()
	e := &oidc19{T: t, idp: startMockOIDCProvider(t)}
	t.Cleanup(e.idp.server.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	e.ledger = audit.NewLogger(st, nil)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BaseURL: "https://pam.example.com.au", AuthMode: config.AuthModeOIDC, SessionTTL: time.Hour, VaultKey: key, OIDC: config.OIDCConfig{
		Issuer: e.idp.server.URL, ClientID: "sliprail-client-id", RedirectURL: "https://pam.example.com.au/api/v1/auth/oidc/callback", AdminGroup: "Sliprail Admins", RequireMFA: true}}
	e.people = auth.NewService(st, cfg, e.ledger)
	e.srv = api.NewServer(cfg, st, e.ledger, e.people, broker.NewBroker(st, cipher, e.ledger), pam.NewService(st, e.ledger, false, key))
	log.SetOutput(&e.out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return e
}

func (e *oidc19) signIn(claims mockOIDCClaims) *httptest.ResponseRecorder {
	e.Helper()
	login := httptest.NewRecorder()
	e.srv.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
	state := e.idp.simulateAuthorize(login.Header().Get("Location"), "code", claims)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=code&state="+state, nil)
	for _, c := range login.Result().Cookies() {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

// Microsoft: "The multipleauthn and mfa values are emitted only when the user has completed MFA", and "Device based X509
// authentication" is x509. So a password on a computer with a certificate is not MFA.
// https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference
func TestPasswordAndTheCertificateOfTheComputerIsNotMFA(t *testing.T) {
	for _, amr := range [][]string{{"pwd", "x509"}, {"pwd", "rsa"}} {
		e := newOIDCRig(t)
		w := e.signIn(mockOIDCClaims{Subject: "1", Email: "sam@example.com.au", Groups: []string{"Sliprail Admins"}, AMR: amr})
		if signedIn := strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), " "), auth.SessionCookieName+"="); signedIn && w.Code == http.StatusFound {
			t.Errorf("amr %q has no mfa, and SLIPRAIL_OIDC_REQUIRE_MFA=true lets this person in as an administrator", amr)
		}
	}
	// Control: a password alone is refused.
	if w := newOIDCRig(t).signIn(mockOIDCClaims{Subject: "1", Email: "sam@example.com.au", AMR: []string{"pwd"}}); w.Code == http.StatusFound {
		t.Error("INVALID")
	}
}

// Anyone can call the callback. Until there is an administrator, each call writes a line to the server log.
func TestStrangerFillsTheServerLog(t *testing.T) {
	e := newOIDCRig(t)
	const calls = 500
	for i := range calls {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?error=x&error_description="+url.QueryEscape(strings.Repeat("your server is broken ", 9)+fmt.Sprint(i)), nil)
		r.RemoteAddr = "203.0.113.9:4000"
		e.srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	e.ledger.RecordCounted()
	events, err := e.ledger.Query(context.Background(), audit.QueryFilter{Limit: 1000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(e.out.String(), "\n"); lines > 50 {
		t.Errorf("%d calls without signing in wrote %d lines, %d bytes, to the server log. The audit log has %d events", calls, lines, e.out.Len(), len(events))
	}
}

// Names of groups and people come from outside. They must not be able to forge a line of the log.
func TestNamesDoNotForgeLogLines(t *testing.T) {
	e := newOIDCRig(t)
	e.signIn(mockOIDCClaims{Subject: "1", Email: "sam@example.com.au", Groups: []string{"a\n2026/12/27 10:00:00 forged"}, AMR: []string{"mfa"}})
	e.signIn(mockOIDCClaims{Subject: "2", Email: "kim@example.com.au", AMR: []string{"x\n2026/12/27 10:00:00 forged"}})
	for line := range strings.Lines(e.out.String()) {
		if strings.HasPrefix(line, "2026/12/27 10:00:00 forged") {
			t.Errorf("a forged line: %q", line)
		}
	}
	if !strings.Contains(e.out.String(), "forged") {
		t.Fatal("INVALID")
	}
}

// No role without the right: names that only look like the group, and built-in names in the groups claim.
func TestNoRoleByAccident(t *testing.T) {
	for _, groups := range []any{[]string{"admin"}, []string{"sliprail.admin"}, "Sliprail Admins, Staff", []string{"Sliprail Admins2"}, map[string]any{"name": "Sliprail Admins"}, []any{[]string{"Sliprail Admins"}}, "", nil} {
		e := newOIDCRig(t)
		e.signIn(mockOIDCClaims{Subject: "1", Email: "sam@example.com.au", Groups: groups, AMR: []string{"mfa"}})
		all, err := e.people.ListUsers(context.Background())
		if err != nil || len(all) != 1 || all[0].Role != auth.RoleOperator {
			t.Errorf("groups %v: %+v %v", groups, all, err)
		}
	}
}

// One customer often has 65,536 IPv6 networks of the size that counts as one address.
func TestManyNetworksOfOneCustomer(t *testing.T) {
	e := newOIDCRig(t)
	const calls = 1500
	for i := range calls {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state=y", nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:1:%x::1]:4000", i)
		e.srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	events, err := e.ledger.Query(context.Background(), audit.QueryFilter{Action: "auth.oidc_callback", Limit: 10_000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) > calls/2 {
		t.Errorf("%d calls from one /48 without signing in made %d audit events", calls, len(events))
	}
}
