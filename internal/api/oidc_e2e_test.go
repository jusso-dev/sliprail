package api_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type mockOIDCClaims struct {
	TenantID string
	Subject  string
	Email    string
	Name     string
	Groups   any
	AMR      any
}

type mockOIDCProvider struct {
	server *httptest.Server
	priv   *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	nextClaims    mockOIDCClaims
	pendingCode   string
	pendingNonce  string
	pendingChal   string
	verifyPKCEErr string
}

func startMockOIDCProvider(t *testing.T) *mockOIDCProvider {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key for mock OIDC IdP: %v", err)
	}
	m := &mockOIDCProvider{
		priv: priv,
		kid:  "sliprail-mock-entra-key-1",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.server.URL,
			"authorization_endpoint":                m.server.URL + "/authorize",
			"token_endpoint":                        m.server.URL + "/token",
			"jwks_uri":                              m.server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(m.priv.N.Bytes())
		eBytes := big.NewInt(int64(m.priv.E)).Bytes()
		e := base64.RawURLEncoding.EncodeToString(eBytes)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": m.kid,
					"n":   n,
					"e":   e,
				},
			},
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		verifier := r.FormValue("code_verifier")

		m.mu.Lock()
		expectedCode := m.pendingCode
		expectedChal := m.pendingChal
		nonce := m.pendingNonce
		claims := m.nextClaims
		m.mu.Unlock()

		if code == "" || code != expectedCode {
			http.Error(w, "invalid authorization code", http.StatusBadRequest)
			return
		}
		// Enforce PKCE S256 verification on the mock IdP side!
		sum := sha256.Sum256([]byte(verifier))
		gotChal := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChal != expectedChal {
			m.mu.Lock()
			m.verifyPKCEErr = "pkce mismatch"
			m.mu.Unlock()
			http.Error(w, "invalid PKCE code_verifier", http.StatusBadRequest)
			return
		}

		idToken := m.signIDToken(t, "sliprail-client-id", nonce, claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})
	m.server = httptest.NewServer(mux)
	return m
}

func (m *mockOIDCProvider) signIDToken(t *testing.T, aud, nonce string, c mockOIDCClaims) string {
	t.Helper()
	now := time.Now().UTC()
	headerJSON, _ := json.Marshal(map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": m.kid,
	})
	payloadJSON, _ := json.Marshal(map[string]any{
		"iss":                m.server.URL,
		"sub":                c.Subject,
		"oid":                c.Subject,
		"tid":                c.TenantID,
		"aud":                aud,
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"nonce":              nonce,
		"email":              c.Email,
		"preferred_username": c.Email,
		"name":               c.Name,
		"groups":             c.Groups,
		"amr":                c.AMR,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256 ID token: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (m *mockOIDCProvider) simulateAuthorize(authURL string, code string, claims mockOIDCClaims) string {
	u, _ := url.Parse(authURL)
	q := u.Query()
	m.mu.Lock()
	m.pendingCode = code
	m.pendingNonce = q.Get("nonce")
	m.pendingChal = q.Get("code_challenge")
	m.nextClaims = claims
	m.mu.Unlock()
	return q.Get("state")
}

func TestOIDCEntraFullFlowTenantPinningAndMFAEnforcement(t *testing.T) {
	idp := startMockOIDCProvider(t)
	defer idp.server.Close()

	const expectedTenant = "a1b2c3d4-acme-au-tenant"

	st, err := store.Open(filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://localhost:8080",
		OrgName:       "Acme IT AU",
		DataResidency: "Australia (Sydney)",
		AuthMode:      config.AuthModeOIDC,
		DemoMode:      false,
		SessionTTL:    time.Hour,
		VaultKey:      key,
		OIDC: config.OIDCConfig{
			Issuer:          idp.server.URL,
			ClientID:        "sliprail-client-id",
			ClientSecret:    "sliprail-client-secret",
			RedirectURL:     "http://localhost:8080/api/v1/auth/oidc/callback",
			AdminGroup:      "sliprail-admins",
			ApproverGroup:   "sliprail-approvers",
			AuditorGroup:    "sliprail-auditors",
			AllowedTenantID: expectedTenant,
			RequireMFA:      true,
			Scopes:          []string{"openid", "profile", "email"},
		},
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	srv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc)

	runOIDCFlow := func(code string, claims mockOIDCClaims) *httptest.ResponseRecorder {
		loginRec := httptest.NewRecorder()
		srv.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
		if loginRec.Code != http.StatusFound {
			t.Fatalf("expected 302 redirect from /oidc/login, got %d: %s", loginRec.Code, loginRec.Body.String())
		}
		authURL := loginRec.Header().Get("Location")
		if !strings.Contains(authURL, "code_challenge_method=S256") {
			t.Fatalf("expected PKCE S256 in authorize URL: %s", authURL)
		}
		state := idp.simulateAuthorize(authURL, code, claims)

		cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code="+code+"&state="+state, nil)
		for _, ck := range loginRec.Result().Cookies() {
			cbReq.AddCookie(ck)
		}
		cbRec := httptest.NewRecorder()
		srv.ServeHTTP(cbRec, cbReq)
		return cbRec
	}

	// 1. Happy path: matching Entra tenant + phishing-resistant FIDO2 MFA + admin group -> 302 + session cookie!
	okRec := runOIDCFlow("code-ok-1", mockOIDCClaims{
		TenantID: expectedTenant,
		Subject:  "oid-admin-01",
		Email:    "justin@acmeit.au",
		Name:     "Justin Admin",
		Groups:   []string{"sliprail-admins"},
		AMR:      []string{"pwd", "mfa", "fido"},
	})
	if okRec.Code != http.StatusFound {
		t.Fatalf("expected 302 success on valid OIDC callback, got %d: %s", okRec.Code, okRec.Body.String())
	}
	var sessionCk *http.Cookie
	for _, ck := range okRec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName && ck.Value != "" {
			sessionCk = ck
		}
	}
	if sessionCk == nil {
		t.Fatalf("expected Sliprail session cookie after valid OIDC callback")
	}
	meRec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", sessionCk, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected /me 200 after OIDC login, got %d", meRec.Code)
	}
	var meOut struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &meOut)
	if meOut.User.Email != "justin@acmeit.au" || meOut.User.Role != auth.RoleAdmin || meOut.User.TenantID != expectedTenant {
		t.Fatalf("unexpected OIDC provisioned user: %+v", meOut.User)
	}

	// 2. Cross-tenant sign-in (foreign Entra tid) must be refused with 403 + auth.oidc_tenant_refused audit event!
	badTenantRec := runOIDCFlow("code-bad-tenant", mockOIDCClaims{
		TenantID: "evil-foreign-tenant-id",
		Subject:  "oid-attacker",
		Email:    "attacker@evil.example",
		Name:     "Foreign Tenant",
		Groups:   []string{"sliprail-admins"},
		AMR:      []string{"mfa"},
	})
	if badTenantRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant OIDC login, got %d: %s", badTenantRec.Code, badTenantRec.Body.String())
	}

	// 3. Password-only ID token (missing MFA in amr) must be refused with 403 + auth.oidc_mfa_refused audit event!
	noMFARec := runOIDCFlow("code-no-mfa", mockOIDCClaims{
		TenantID: expectedTenant,
		Subject:  "oid-nomfa",
		Email:    "nomfa@acmeit.au",
		Name:     "No MFA User",
		Groups:   []string{"sliprail-approvers"},
		AMR:      []string{"pwd"},
	})
	if noMFARec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-MFA OIDC ID token when RequireMFA=true, got %d: %s", noMFARec.Code, noMFARec.Body.String())
	}

	// 4. Verify both high-severity refusal events were recorded in the tamper-evident audit ledger.
	ctx := context.Background()
	tenantEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "auth.oidc_tenant_refused", Limit: 5}, false)
	mfaEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "auth.oidc_mfa_refused", Limit: 5}, false)
	if len(tenantEvents) != 1 || len(mfaEvents) != 1 {
		t.Fatalf("expected 1 tenant_refused and 1 mfa_refused audit event, got tenant=%d mfa=%d", len(tenantEvents), len(mfaEvents))
	}
}

// People sign in with a browser, so a problem must bring them back to a page that explains it, and a sign-in that works
// must bring them to the page that they wanted.
func TestIdentityProviderSignInInABrowser(t *testing.T) {
	idp := startMockOIDCProvider(t)
	defer idp.server.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "browser.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := make([]byte, 32)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st, nil)
	serve := func(issuer string) *api.Server {
		cfg := &config.Config{BaseURL: "http://localhost:8080", AuthMode: config.AuthModeOIDC, SessionTTL: time.Hour, VaultKey: key, OIDC: config.OIDCConfig{
			Issuer: issuer, ClientID: "sliprail-client-id", ClientSecret: "s", RedirectURL: "http://localhost:8080/api/v1/auth/oidc/callback",
			AdminGroup: "admins", AllowedTenantID: "tenant-1", RequireMFA: true, Scopes: []string{"openid"},
		}}
		return api.NewServer(cfg, st, log, auth.NewService(st, cfg, log), broker.NewBroker(st, cipher, log), pam.NewService(st, log, false, key))
	}
	srv := serve(idp.server.URL)
	get := func(srv *api.Server, address string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, address, nil)
		r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	signIn := func(page string, claims mockOIDCClaims) string {
		t.Helper()
		login := get(srv, "/api/v1/auth/oidc/login?page="+url.QueryEscape(page), nil)
		state := idp.simulateAuthorize(login.Header().Get("Location"), "code", claims)
		return get(srv, "/api/v1/auth/oidc/callback?code=code&state="+state, login.Result().Cookies()).Header().Get("Location")
	}
	good := mockOIDCClaims{Subject: "sub-1", Email: "sam@acme.au", TenantID: "tenant-1", AMR: []string{"mfa"}}
	for page, want := range map[string]string{
		"/?tab=requests":                  "/?tab=requests",
		"":                                "/",
		"https://example.com/?tab=x":      "/",
		"//example.com":                   "/",
		"/?tab=requests\r\nSet-Cookie: x": "/",
		"/api/v1/auth/logout":             "/",
	} {
		if got := signIn(page, good); got != want {
			t.Errorf("page %q: sent to %q, want %q", page, got, want)
		}
	}
	noMFA, otherTenant := good, good
	noMFA.AMR, otherTenant.TenantID = []string{"pwd"}, "tenant-2"
	if got := signIn("/?tab=requests", noMFA); got != "/?signin=mfa&tab=requests" {
		t.Errorf("without MFA: %q", got)
	}
	noAMR := good
	noAMR.AMR = nil
	if got := signIn("", noAMR); got != "/?signin=mfa-unknown" {
		t.Errorf("without amr: %q", got)
	}
	if got := signIn("", otherTenant); got != "/?signin=tenant" {
		t.Errorf("another tenant: %q", got)
	}
	for name, c := range map[string]struct {
		srv           *api.Server
		address, want string
	}{
		"cancelled":           {srv, "/api/v1/auth/oidc/callback?error=access_denied&error_description=No+role", "/?signin=refused"},
		"no cookies":          {srv, "/api/v1/auth/oidc/callback?code=x&state=y", "/?signin=expired"},
		"provider is offline": {serve("http://127.0.0.1:1"), "/api/v1/auth/oidc/login", "/?signin=provider"},
	} {
		if w := get(c.srv, c.address, nil); w.Code != http.StatusFound || w.Header().Get("Location") != c.want {
			t.Errorf("%s: got %d %q, want %q", name, w.Code, w.Header().Get("Location"), c.want)
		}
	}
	if _, err := st.DB().Exec(`UPDATE users SET enabled = 0 WHERE email = 'sam@acme.au'`); err != nil {
		t.Fatal(err)
	}
	if got := signIn("", good); got != "/?signin=disabled" {
		t.Errorf("turned off: %q", got)
	}
}

// The settings are not right yet, so nobody becomes an administrator, and nobody can open the audit log. The server log must say why.
func TestServerLogExplainsWhyThereIsNoAdministrator(t *testing.T) {
	idp := startMockOIDCProvider(t)
	defer idp.server.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, key := audit.NewLogger(st, nil), make([]byte, 32)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BaseURL: "https://pam.example.com.au", AuthMode: config.AuthModeOIDC, SessionTTL: time.Hour, VaultKey: key, OIDC: config.OIDCConfig{
		Issuer: idp.server.URL, ClientID: "sliprail-client-id", RedirectURL: "https://pam.example.com.au/api/v1/auth/oidc/callback", AdminGroup: "Sliprail Admins", RequireMFA: true}}
	srv := api.NewServer(cfg, st, ledger, auth.NewService(st, cfg, ledger), broker.NewBroker(st, cipher, ledger), pam.NewService(st, ledger, false, key))
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	signIn := func(claims mockOIDCClaims) string {
		t.Helper()
		out.Reset()
		login := httptest.NewRecorder()
		srv.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
		state := idp.simulateAuthorize(login.Header().Get("Location"), "code", claims)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=code&state="+state, nil)
		for _, c := range login.Result().Cookies() {
			r.AddCookie(c)
		}
		srv.ServeHTTP(httptest.NewRecorder(), r)
		return out.String()
	}
	sam := mockOIDCClaims{Subject: "1", Email: "sam@example.com.au"}
	if got := signIn(sam); !strings.Contains(got, "there is no administrator yet") || !strings.Contains(got, "amr") {
		t.Errorf("without amr the log says %q", got)
	}
	sam.AMR, sam.Groups = "mfa", "Staff"
	if got := signIn(sam); !strings.Contains(got, `"Sliprail Admins"`) || !strings.Contains(got, `["Staff"]`) || !strings.Contains(got, "sam@example.com.au signed in as operator") {
		t.Errorf("in another group the log says %q", got)
	}
	sam.Groups = "Sliprail Admins"
	if got := signIn(sam); got != "" {
		t.Errorf("the first administrator signs in, and the log says %q", got)
	}
	if got := signIn(mockOIDCClaims{Subject: "2", Email: "kim@example.com.au", AMR: []string{"mfa"}, Groups: []string{"Staff"}}); got != "" {
		t.Errorf("there is an administrator, but the log says %q", got)
	}
	if users, err := auth.NewService(st, cfg, ledger).ListUsers(context.Background()); err != nil || len(users) != 2 || users[0].Role == users[1].Role {
		t.Errorf("%+v %v", users, err)
	}
}

func TestSignInButtonNamesTheProvider(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://login.microsoftonline.com/a1b2/v2.0":     "Microsoft",
		"https://LOGIN.microsoftonline.us/a1b2/v2.0":      "Microsoft",
		"https://id.example.com.au/realms/staff":          "",
		"https://login.microsoftonline.com.example.test/": "",
	} {
		if got := (config.OIDCConfig{Issuer: issuer}).ProviderName(); got != want {
			t.Errorf("%s: %q", issuer, got)
		}
	}
}
