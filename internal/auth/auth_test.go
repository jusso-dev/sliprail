package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("SovereignPam!2026")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("expected argon2id hash prefix, got %q", hash)
	}
	if !VerifyPassword("SovereignPam!2026", hash) {
		t.Fatalf("expected valid password to verify")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatalf("expected wrong password to fail")
	}
	// Malformed Argon2id encodings must always fail closed.
	for _, malformed := range []string{
		"prefix" + hash,
		strings.Replace(hash, "m=65536,t=3,p=2", "m=65536,m=65536,t=3,p=2", 1),
		strings.Replace(hash, "m=65536,t=3,p=2", "m=65536,t=3,p=2,x=1", 1),
		strings.Replace(hash, "m=65536,t=3,p=2", "m=65536,t=3", 1),
	} {
		if VerifyPassword("SovereignPam!2026", malformed) {
			t.Fatalf("expected malformed Argon2id hash %q to be rejected", malformed)
		}
	}
}

func TestLocalAuthDemoPersonasSessionAndRBAC(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		BaseURL:    "http://localhost:8080",
		AuthMode:   config.AuthModeLocal,
		DemoMode:   true,
		SessionTTL: time.Hour,
	}
	auditLog := audit.NewLogger(st, nil)
	svc := NewService(st, cfg, auditLog)

	if err := svc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}

	// Wrong password fails and records audit event.
	if _, _, _, err := svc.AuthenticateLocal(ctx, "alice.operator@acme.demo", "badpass", "127.0.0.1", "test"); err == nil {
		t.Fatalf("expected invalid credentials error")
	}

	// Valid password succeeds.
	alice, token, _, err := svc.AuthenticateLocal(ctx, "alice.operator@acme.demo", DemoPassword, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("authenticate local: %v", err)
	}
	if alice.Role != RoleOperator {
		t.Fatalf("expected operator role, got %s", alice.Role)
	}

	// Session authentication works.
	resolved, err := svc.AuthenticateSession(ctx, token)
	if err != nil || resolved.Email != alice.Email {
		t.Fatalf("expected valid session for alice, got err=%v", err)
	}

	// RBAC middleware denies operator on admin-only handler.
	adminHandler := svc.RequireAuth(svc.RequireRoles(RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/targets", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: token})
	rec := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator on admin route, got %d", rec.Code)
	}

	// Demo persona sign-in as admin works when DemoMode=true.
	carol, adminToken, _, err := svc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	if err != nil || carol.Role != RoleAdmin {
		t.Fatalf("demo persona admin sign-in failed: %v", err)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/targets", nil)
	req2.AddCookie(&http.Cookie{Name: SessionCookieName, Value: adminToken})
	rec2 := httptest.NewRecorder()
	adminHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin on admin route, got %d", rec2.Code)
	}

	// CSRF middleware rejects cross-origin POST.
	csrfWrapped := CSRFOriginCheck("http://localhost:8080")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	csrfReq := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/v1/targets", nil)
	csrfReq.Header.Set("Origin", "https://evil.example")
	csrfRec := httptest.NewRecorder()
	csrfWrapped.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", csrfRec.Code)
	}

	// Logout invalidates token.
	if err := svc.Logout(ctx, token, alice, "127.0.0.1", false); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := svc.AuthenticateSession(ctx, token); err == nil {
		t.Fatalf("expected invalidated session after logout")
	}

	// Verify audit chain is valid.
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid || ver.TotalEvents < 4 {
		t.Fatalf("expected valid audit chain, got %+v (err=%v)", ver, err)
	}
}

func TestOIDCEntraPKCEFlowEndToEnd(t *testing.T) {
	ctx := context.Background()

	// Generate ephemeral RSA-2048 signing key for mock Entra ID / OIDC IdP.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const keyID = "entra-test-kid-1"
	const clientID = "sliprail-entra-app"

	var (
		capturedChallenge string
		capturedNonce     string
		idpServer         *httptest.Server
	)

	idpServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                idpServer.URL,
				"authorization_endpoint":                idpServer.URL + "/authorize",
				"token_endpoint":                        idpServer.URL + "/token",
				"jwks_uri":                              idpServer.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			n := base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"kty": "RSA",
						"use": "sig",
						"alg": "RS256",
						"kid": keyID,
						"n":   n,
						"e":   e,
					},
				},
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// Verify PKCE S256 verifier matches challenge captured during /authorize.
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != capturedChallenge {
				t.Errorf("PKCE challenge mismatch: expected %s, got %s", capturedChallenge, gotChallenge)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			now := time.Now().Unix()
			idToken := signTestRS256JWT(t, rsaKey, keyID, map[string]any{
				"iss":                idpServer.URL,
				"aud":                clientID,
				"sub":                "entra-sub-001",
				"oid":                "11111111-2222-3333-4444-555555555555",
				"tid":                "au-sovereign-tenant-01",
				"preferred_username": "morgan.approver@acmeit.com.au",
				"name":               "Morgan Reid",
				"nonce":              capturedNonce,
				"groups":             []string{"sliprail-approvers"},
				"iat":                now,
				"exp":                now + 300,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-token",
				"token_type":   "Bearer",
				"expires_in":   300,
				"id_token":     idToken,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idpServer.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	oidcCfg := config.OIDCConfig{
		Issuer:        idpServer.URL,
		ClientID:      clientID,
		ClientSecret:  "test-client-secret",
		RedirectURL:   "http://localhost:8080/api/v1/auth/oidc/callback",
		AdminGroup:    "sliprail-admins",
		ApproverGroup: "sliprail-approvers",
		AuditorGroup:  "sliprail-auditors",
		Scopes:        []string{"openid", "profile", "email"},
	}
	cfg := &config.Config{
		BaseURL:    "http://localhost:8080",
		AuthMode:   config.AuthModeOIDC,
		SessionTTL: time.Hour,
		OIDC:       oidcCfg,
	}

	auditLog := audit.NewLogger(st, nil)
	svc := NewService(st, cfg, auditLog)
	client := NewOIDCClient(oidcCfg, false, idpServer.Client())
	svc.SetOIDCClient(client)

	// Step 1: BeginAuth produces PKCE redirect URL and state/nonce/verifier cookies scoped to callback path.
	beginRec := httptest.NewRecorder()
	authURLStr, err := client.BeginAuth(ctx, beginRec)
	if err != nil {
		t.Fatalf("begin auth: %v", err)
	}
	for _, c := range beginRec.Result().Cookies() {
		if c.Path != "/api/v1/auth/oidc/callback" {
			t.Fatalf("expected OIDC cookie %s scoped to /api/v1/auth/oidc/callback, got %q", c.Name, c.Path)
		}
	}
	// Crafted OIDC error callback with CRLF control chars must be sanitised.
	errReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?error=access_denied%0d%0aInjected:hdr&error_description="+url.QueryEscape(strings.Repeat("x", 300)), nil)
	if _, cbErr := client.HandleCallback(ctx, httptest.NewRecorder(), errReq); cbErr == nil || strings.ContainsAny(cbErr.Error(), "\r\n") || len(cbErr.Error()) > 320 {
		t.Fatalf("expected sanitised bounded OIDC error callback, got %v", cbErr)
	}
	authURL, err := url.Parse(authURLStr)
	if err != nil {
		t.Fatalf("parse auth url: %v", err)
	}
	capturedChallenge = authURL.Query().Get("code_challenge")
	capturedNonce = authURL.Query().Get("nonce")
	state := authURL.Query().Get("state")
	if authURL.Query().Get("code_challenge_method") != "S256" || capturedChallenge == "" {
		t.Fatalf("expected S256 PKCE parameters in auth URL")
	}

	// Step 2: Callback with forged state must fail.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=abc&state=forged", nil)
	for _, c := range beginRec.Result().Cookies() {
		badReq.AddCookie(c)
	}
	if _, err := client.HandleCallback(ctx, httptest.NewRecorder(), badReq); err == nil {
		t.Fatalf("expected error on OIDC state mismatch")
	}

	// Step 3: Callback with matching state + cookies verifies JWT, maps group -> approver.
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(state), nil)
	for _, c := range beginRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	ident, err := client.HandleCallback(ctx, cbRec, cbReq)
	if err != nil {
		t.Fatalf("handle OIDC callback: %v", err)
	}
	if ident.Email != "morgan.approver@acmeit.com.au" || ident.Role != RoleApprover || ident.TenantID != "au-sovereign-tenant-01" {
		t.Fatalf("unexpected OIDC identity: %+v", ident)
	}

	// Step 4: Upsert user and mint Sliprail session.
	user, sessionTok, _, err := svc.UpsertOIDCUser(ctx, ident, "10.20.30.40", "Chrome")
	if err != nil {
		t.Fatalf("upsert OIDC user: %v", err)
	}
	if user.AuthProvider != "oidc" || user.Role != RoleApprover {
		t.Fatalf("unexpected provisioned user: %+v", user)
	}
	resolved, err := svc.AuthenticateSession(ctx, sessionTok)
	if err != nil || resolved.ID != user.ID {
		t.Fatalf("expected OIDC session to authenticate")
	}
}

func TestOIDCSubjectHijackEmailUnverifiedAndRedirectProtection(t *testing.T) {
	ctx := context.Background()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const keyID = "entra-sec-kid-1"
	const clientID = "sliprail-sec-app"

	var (
		capturedNonce string
		tokenMode     atomic.Value // "unverified" | "redirect"
		redirectHit   atomic.Bool
		idpServer     *httptest.Server
	)
	tokenMode.Store("unverified")

	evilRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilRedirect.Close()

	idpServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                                idpServer.URL,
				"authorization_endpoint":                idpServer.URL + "/authorize",
				"token_endpoint":                        idpServer.URL + "/token",
				"jwks_uri":                              idpServer.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/jwks":
			n := base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": keyID, "n": n, "e": e}},
			})
		case "/token":
			if tokenMode.Load().(string) == "redirect" {
				http.Redirect(w, r, evilRedirect.URL+"/steal", http.StatusFound)
				return
			}
			now := time.Now().Unix()
			idToken := signTestRS256JWT(t, rsaKey, keyID, map[string]any{
				"iss":            idpServer.URL,
				"aud":            clientID,
				"sub":            "sub-unverified",
				"oid":            "oid-unverified",
				"tid":            "au-tenant",
				"email":          "unverified@acmeit.com.au",
				"email_verified": false,
				"name":           "Unverified User",
				"nonce":          capturedNonce,
				"iat":            now,
				"exp":            now + 300,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok",
				"token_type":   "Bearer",
				"expires_in":   300,
				"id_token":     idToken,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idpServer.Close()

	oidcCfg := config.OIDCConfig{
		Issuer:       idpServer.URL,
		ClientID:     clientID,
		ClientSecret: "secret-never-redirect",
		RedirectURL:  "http://localhost:8080/api/v1/auth/oidc/callback",
		Scopes:       []string{"openid", "profile", "email"},
	}
	client := NewOIDCClient(oidcCfg, false, idpServer.Client())

	runCallback := func() error {
		beginRec := httptest.NewRecorder()
		authURLStr, err := client.BeginAuth(ctx, beginRec)
		if err != nil {
			t.Fatalf("begin auth: %v", err)
		}
		u, _ := url.Parse(authURLStr)
		capturedNonce = u.Query().Get("nonce")
		state := u.Query().Get("state")
		cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=code123&state="+url.QueryEscape(state), nil)
		for _, c := range beginRec.Result().Cookies() {
			cbReq.AddCookie(c)
		}
		_, cbErr := client.HandleCallback(ctx, httptest.NewRecorder(), cbReq)
		return cbErr
	}

	// 1. Explicit email_verified=false must fail closed with ErrOIDCEmailUnverified!
	if err := runCallback(); !errors.Is(err, ErrOIDCEmailUnverified) {
		t.Fatalf("expected ErrOIDCEmailUnverified for email_verified=false, got %v", err)
	}

	// 2. Token endpoint 302 redirect must be blocked without leaking client_secret to evilRedirect!
	tokenMode.Store("redirect")
	if err := runCallback(); err == nil {
		t.Fatalf("expected token endpoint redirect to fail")
	}
	if redirectHit.Load() {
		t.Fatalf("OIDC token exchange followed 302 redirect and leaked client_secret!")
	}

	// 3. UpsertOIDCUser subject/tenant hijack protection + legitimate Entra ID UPN rename continuity.
	st, err := store.Open(filepath.Join(t.TempDir(), "oidc-hijack.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	auditLog := audit.NewLogger(st, nil)
	svc := NewService(st, &config.Config{
		BaseURL:    "http://localhost:8080",
		AuthMode:   config.AuthModeOIDC,
		SessionTTL: time.Hour,
	}, auditLog)

	origUser, _, _, err := svc.UpsertOIDCUser(ctx, OIDCIdentity{
		Subject:     "oid-alice-111",
		TenantID:    "tenant-au-01",
		Email:       "alice.smith@acmeit.com.au",
		DisplayName: "Alice Smith",
		Role:        RoleAdmin,
	}, "10.0.0.1", "Browser")
	if err != nil {
		t.Fatalf("initial OIDC provision: %v", err)
	}

	// Different subject attempting to claim alice.smith@acmeit.com.au -> MUST FAIL CLOSED!
	if _, _, _, err := svc.UpsertOIDCUser(ctx, OIDCIdentity{
		Subject:     "oid-attacker-999",
		TenantID:    "tenant-au-01",
		Email:       "alice.smith@acmeit.com.au",
		DisplayName: "Attacker",
		Role:        RoleAdmin,
	}, "203.0.113.99", "Browser"); !errors.Is(err, ErrOIDCSubjectMismatch) {
		t.Fatalf("expected ErrOIDCSubjectMismatch on conflicting subject, got %v", err)
	}

	// Same subject but different tenant trying to match by email -> MUST FAIL CLOSED!
	if _, _, _, err := svc.UpsertOIDCUser(ctx, OIDCIdentity{
		Subject:     "oid-alice-111",
		TenantID:    "tenant-foreign-99",
		Email:       "alice.smith@acmeit.com.au",
		DisplayName: "Alice Foreign",
		Role:        RoleAdmin,
	}, "203.0.113.99", "Browser"); !errors.Is(err, ErrOIDCSubjectMismatch) {
		t.Fatalf("expected ErrOIDCSubjectMismatch on conflicting tenant, got %v", err)
	}

	// Verify high-severity audit events were recorded for subject/tenant hijack attempts!
	hijackEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "auth.oidc_subject_mismatch"}, false)
	if err != nil || len(hijackEvents) != 2 {
		t.Fatalf("expected 2 auth.oidc_subject_mismatch audit events, got %d (err=%v)", len(hijackEvents), err)
	}

	// Legitimate Entra ID email/UPN rename for the same (oid, tid) must preserve the same user ID!
	renamedUser, _, _, err := svc.UpsertOIDCUser(ctx, OIDCIdentity{
		Subject:     "oid-alice-111",
		TenantID:    "tenant-au-01",
		Email:       "alice.jones@acmeit.com.au",
		DisplayName: "Alice Jones",
		Role:        RoleAdmin,
	}, "10.0.0.2", "Browser")
	if err != nil {
		t.Fatalf("legitimate UPN rename failed: %v", err)
	}
	if renamedUser.ID != origUser.ID || renamedUser.Email != "alice.jones@acmeit.com.au" {
		t.Fatalf("expected UPN rename to preserve user ID %s, got %+v", origUser.ID, renamedUser)
	}
}

func TestAccountValidationConcurrentLastAdminProtectionAndSelfServiceHardening(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth-hardening.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		BaseURL:    "http://localhost:8080",
		AuthMode:   config.AuthModeHybrid,
		DemoMode:   true,
		SessionTTL: time.Hour,
	}
	auditLog := audit.NewLogger(st, nil)
	svc := NewService(st, cfg, auditLog)

	// 1. CreateLocalUser validates email/displayName/control chars and reports clean duplicate errors.
	for _, bad := range []struct {
		email string
		name  string
	}{
		{"not-an-email", "Valid Name"},
		{"space user@acme.au", "Valid Name"},
		{"ctrl\n@acme.au", "Valid Name"},
		{"valid@acme.au", "Bad\r\nName"},
		{"valid@acme.au", strings.Repeat("a", 129)},
	} {
		if _, err := svc.CreateLocalUser(ctx, bad.email, bad.name, RoleOperator, "quokka-driftwood-teapot"); err == nil {
			t.Fatalf("expected invalid user (%q, %q) to be rejected", bad.email, bad.name)
		}
	}

	admin1, err := svc.CreateLocalUser(ctx, "admin1@acme.au", "Admin One", RoleAdmin, "quokka-jacaranda-teapot")
	if err != nil {
		t.Fatalf("create admin1: %v", err)
	}
	if _, err := svc.CreateLocalUser(ctx, "admin1@acme.au", "Dup", RoleOperator, "quokka-wattle-teapot"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected clean duplicate email error, got %v", err)
	}
	admin2, err := svc.CreateLocalUser(ctx, "admin2@acme.au", "Admin Two", RoleAdmin, "quokka-magpie-teapot")
	if err != nil {
		t.Fatalf("create admin2: %v", err)
	}

	// 2. UpsertOIDCUser rejects invalid role and malformed claims.
	if _, _, _, err := svc.UpsertOIDCUser(ctx, OIDCIdentity{
		Subject: "sub-bad-role",
		Email:   "oidc@acme.au",
		Role:    Role("superadmin"),
	}, "127.0.0.1", "Test"); err == nil {
		t.Fatalf("expected invalid OIDC role to be rejected")
	}

	// 3. Two admins concurrently attempting to disable each other must NEVER leave zero enabled admins.
	falseVal := false
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, uErr := svc.UpdateUser(ctx, admin1, "127.0.0.1", admin2.ID, nil, &falseVal)
		errs <- uErr
	}()
	go func() {
		defer wg.Done()
		_, uErr := svc.UpdateUser(ctx, admin2, "127.0.0.1", admin1.ID, nil, &falseVal)
		errs <- uErr
	}()
	wg.Wait()
	close(errs)

	succeeded := 0
	for e := range errs {
		if e == nil {
			succeeded++
		}
	}
	if succeeded > 1 {
		t.Fatalf("concurrent mutual admin disable left zero enabled administrators (succeeded=%d)!", succeeded)
	}
	users, err := svc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	enabledAdmins := 0
	for _, u := range users {
		if u.Role == RoleAdmin && u.Enabled {
			enabledAdmins++
		}
	}
	if enabledAdmins < 1 {
		t.Fatalf("expected at least 1 enabled administrator after concurrent disable race, got %d", enabledAdmins)
	}

	// 4. ChangeOwnPassword clears prior failed_login_count and revokes other sessions atomically.
	op, err := svc.CreateLocalUser(ctx, "ops@acme.au", "Ops User", RoleOperator, "quokka-ferry-teapot")
	if err != nil {
		t.Fatalf("create op: %v", err)
	}
	_, _, _, _ = svc.AuthenticateLocal(ctx, op.Email, "wrong-password-1", "127.0.0.1", "Test")
	_, tok1, _, err := svc.AuthenticateLocal(ctx, op.Email, "quokka-ferry-teapot", "127.0.0.1", "Test")
	if err != nil {
		t.Fatalf("login op 1: %v", err)
	}
	_, tok2, _, err := svc.AuthenticateLocal(ctx, op.Email, "quokka-ferry-teapot", "127.0.0.1", "Test")
	if err != nil {
		t.Fatalf("login op 2: %v", err)
	}
	// Simulate 2 failed attempts before user rotates password.
	_, _, _, _ = svc.AuthenticateLocal(ctx, op.Email, "wrong-again", "127.0.0.1", "Test")
	_, _, _, _ = svc.AuthenticateLocal(ctx, op.Email, "wrong-again-2", "127.0.0.1", "Test")

	revoked, err := svc.ChangeOwnPassword(ctx, op, "127.0.0.1", tok1, "quokka-ferry-teapot", "quokka-mangrove-teapot", false)
	if err != nil || revoked.SessionsRevoked != 1 {
		t.Fatalf("ChangeOwnPassword: revoked=%+v err=%v", revoked, err)
	}
	if _, err := svc.AuthenticateSession(ctx, tok2); err == nil {
		t.Fatalf("expected other session tok2 to be revoked after password rotation")
	}
	refreshed, err := svc.GetUserByID(ctx, op.ID)
	if err != nil || refreshed.FailedLoginCount != 0 {
		t.Fatalf("expected failed_login_count reset to 0 after password change, got %+v (err=%v)", refreshed, err)
	}

	// 4b. Wrong current password with identical new password must return ErrInvalidCurrentPassword (no oracle),
	// and ResetLocalPassword must enforce the maxPasswordBytes ceiling.
	if _, err := svc.ChangeOwnPassword(ctx, op, "127.0.0.1", tok1, "WrongGuess!2026", "WrongGuess!2026", false); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("expected ErrInvalidCurrentPassword before same-password check, got %v", err)
	}
	if _, err := svc.ResetLocalPassword(ctx, admin1, "127.0.0.1", op.ID, strings.Repeat("A", maxPasswordBytes+1)); err == nil || !strings.Contains(err.Error(), "bytes or fewer") {
		t.Fatalf("expected ResetLocalPassword to reject oversized password, got %v", err)
	}

	// 5. ListUsers and RevokeOwnSession must fail closed on cancelled context.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := svc.ListUsers(cancelledCtx); err == nil {
		t.Fatalf("expected ListUsers to fail closed on cancelled context")
	}
	if err := svc.RevokeOwnSession(cancelledCtx, op, "127.0.0.1", "as_deadbeef"); err == nil || errors.Is(err, ErrAuthSessionNotFound) {
		t.Fatalf("expected RevokeOwnSession to return context/DB error rather than ErrAuthSessionNotFound, got %v", err)
	}
}

func signTestRS256JWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": kid,
	})
	claimsJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign RS256 JWT: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}
