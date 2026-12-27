package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
)

func TestOIDCAdversarialTenantMFANonceExpiryAndRoleMatrix(t *testing.T) {
	ctx := context.Background()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	const (
		kid      = "matrix-key-1"
		clientID = "sliprail-au-client"
	)

	var (
		nextClaims map[string]any
		idpServer  *httptest.Server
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
			nBytes := privKey.PublicKey.N.Bytes()
			eBytes := big.NewInt(int64(privKey.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": kid,
					"n":   base64.RawURLEncoding.EncodeToString(nBytes),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/token":
			idToken := signTestRS256JWT(t, privKey, kid, nextClaims)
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
		Issuer:          idpServer.URL,
		ClientID:        clientID,
		ClientSecret:    "secret",
		RedirectURL:     "https://pam.acme.com.au/api/v1/auth/oidc/callback",
		AllowedTenantID: "au-tenant-001",
		RequireMFA:      true,
		AdminGroup:      "sg-admins",
		ApproverGroup:   "sg-approvers",
		AuditorGroup:    "sg-auditors",
	}
	client := NewOIDCClient(oidcCfg, true, idpServer.Client())

	runCallback := func(claimsFn func(nonce string) map[string]any) (OIDCIdentity, error) {
		beginRec := httptest.NewRecorder()
		authURLStr, bErr := client.BeginAuth(ctx, beginRec)
		if bErr != nil {
			t.Fatalf("BeginAuth: %v", bErr)
		}
		u, _ := url.Parse(authURLStr)
		state := u.Query().Get("state")
		nonce := u.Query().Get("nonce")
		nextClaims = claimsFn(nonce)

		cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=ok&state="+url.QueryEscape(state), nil)
		for _, ck := range beginRec.Result().Cookies() {
			cbReq.AddCookie(ck)
		}
		return client.HandleCallback(ctx, httptest.NewRecorder(), cbReq)
	}

	now := time.Now().UTC().Unix()

	// 1. Cross-tenant ID token MUST be rejected with ErrOIDCTenantMismatch.
	if _, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-1", "tid": "foreign-tenant-999",
			"email": "eve@foreign.example", "nonce": nonce, "amr": []string{"mfa"}, "iat": now, "exp": now + 300,
		}
	}); !errors.Is(err, ErrOIDCTenantMismatch) {
		t.Fatalf("expected ErrOIDCTenantMismatch, got %v", err)
	}

	// 2. Password-only ID token (no MFA in amr) MUST be rejected with ErrOIDCMFARequired.
	if _, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-2", "tid": "au-tenant-001",
			"email": "alice@acme.au", "nonce": nonce, "amr": []string{"pwd"}, "iat": now, "exp": now + 300,
		}
	}); !errors.Is(err, ErrOIDCMFARequired) {
		t.Fatalf("expected ErrOIDCMFARequired, got %v", err)
	}

	// 3. Tampered nonce inside signed JWT MUST be rejected.
	if _, err := runCallback(func(_ string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-3", "tid": "au-tenant-001",
			"email": "alice@acme.au", "nonce": "replayed-nonce", "amr": []string{"fido"}, "iat": now, "exp": now + 300,
		}
	}); err == nil {
		t.Fatalf("expected nonce mismatch error")
	}

	// 4. Expired JWT MUST be rejected.
	if _, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-4", "tid": "au-tenant-001",
			"email": "alice@acme.au", "nonce": nonce, "amr": []string{"mfa"}, "iat": now - 600, "exp": now - 60,
		}
	}); err == nil {
		t.Fatalf("expected expired ID token error")
	}

	// 5. Missing email/UPN/preferred_username claim MUST be rejected.
	if _, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-5", "tid": "au-tenant-001",
			"nonce": nonce, "amr": []string{"hwk"}, "iat": now, "exp": now + 300,
		}
	}); err == nil {
		t.Fatalf("expected error for ID token missing email claim")
	}

	// 6. Phishing-resistant FIDO2/passkey claim succeeds and highest-privilege group wins (admin over approver).
	ident, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-6", "oid": "oid-6", "tid": "au-tenant-001",
			"preferred_username": "carol@acme.au", "name": "Carol AU", "nonce": nonce,
			"amr": []string{"fido"}, "groups": []string{"sg-approvers", "sg-admins"}, "iat": now, "exp": now + 300,
		}
	})
	if err != nil || !ident.MFAVerified || ident.Role != RoleAdmin || ident.Email != "carol@acme.au" {
		t.Fatalf("unexpected valid FIDO admin identity: ident=%+v err=%v", ident, err)
	}

	// 7. User with no privileged group defaults strictly to least-privilege operator role.
	opIdent, err := runCallback(func(nonce string) map[string]any {
		return map[string]any{
			"iss": idpServer.URL, "aud": clientID, "sub": "u-7", "tid": "au-tenant-001",
			"upn": "bob.ops@acme.au", "nonce": nonce, "amr": []string{"ngcmfa"}, "iat": now, "exp": now + 300,
		}
	})
	if err != nil || !opIdent.MFAVerified || opIdent.Role != RoleOperator {
		t.Fatalf("expected least-privilege operator role, got ident=%+v err=%v", opIdent, err)
	}
}

func TestScopedAPITokenFailClosedRouteMatrix(t *testing.T) {
	cases := []struct {
		method    string
		path      string
		upgradeWS bool
		wantScope string
	}{
		// Allowed read-only endpoints
		{http.MethodGet, "/api/v1/audit", false, ScopeAuditRead},
		{http.MethodGet, "/api/v1/audit/verify", false, ScopeAuditRead},
		{http.MethodGet, "/api/v1/audit/export", false, ScopeAuditRead},
		{http.MethodGet, "/api/v1/audit/checkpoint", false, ScopeAuditRead},
		{http.MethodGet, "/api/v1/audit/archive", false, ScopeAuditRead},
		{http.MethodGet, "/api/v1/compliance/summary", false, ScopeComplianceRead},
		{http.MethodGet, "/api/v1/compliance/export", false, ScopeComplianceRead},
		{http.MethodGet, "/api/v1/compliance/posture", false, ScopeComplianceRead},
		{http.MethodGet, "/api/v1/dashboard/analytics", false, ScopeComplianceRead},
		{http.MethodGet, "/api/v1/requests/export", false, ScopeComplianceRead},
		{http.MethodGet, "/api/v1/targets", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/targets/export", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/credentials", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/policies/commands", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/policies/commands/export", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/ssh-ca/public-key", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/ssh-ca/certificates", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/ssh-ca/revocations", false, ScopeInventoryRead},
		{http.MethodGet, "/api/v1/sessions", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/sessions/export", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/sessions/s-1/commands", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/sessions/s-1/commands/export", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/sessions/s-1/recording", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/sessions/s-1/transcript", false, ScopeSessionsRead},
		{http.MethodGet, "/api/v1/commands/search", false, ScopeSessionsRead},

		// Strictly fail-closed: all mutating verbs
		{http.MethodPost, "/api/v1/targets", false, ""},
		{http.MethodPut, "/api/v1/targets/t-1", false, ""},
		{http.MethodDelete, "/api/v1/targets/t-1", false, ""},
		{http.MethodPost, "/api/v1/sessions/s-1/kill", false, ""},
		{http.MethodPost, "/api/v1/ssh-ca/revocations", false, ""},
		{http.MethodPatch, "/api/v1/users/u-1", false, ""},

		// Strictly fail-closed: WebSockets and live terminal/spectator routes
		{http.MethodGet, "/api/v1/sessions/connect/ssh", false, ""},
		{http.MethodGet, "/api/v1/sessions/connect/rdp", false, ""},
		{http.MethodGet, "/api/v1/sessions/s-1/watch", false, ""},
		{http.MethodGet, "/api/v1/sessions", true, ""},

		// Strictly fail-closed: non-allowlisted sensitive routes
		{http.MethodGet, "/api/v1/users", false, ""},
		{http.MethodGet, "/api/v1/tokens", false, ""},
		{http.MethodGet, "/api/v1/requests", false, ""},
		{http.MethodGet, "/api/v1/auth/me", false, ""},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.upgradeWS {
			req.Header.Set("Upgrade", "websocket")
		}
		if got := requiredScopeForAPIRequest(req); got != tc.wantScope {
			t.Errorf("%s %s (ws=%t): got scope %q want %q", tc.method, tc.path, tc.upgradeWS, got, tc.wantScope)
		}
	}
}

func TestCSRFOriginCheckAdversarialMatrix(t *testing.T) {
	mw := CSRFOriginCheck("https://pam.acme.com.au")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name     string
		method   string
		host     string
		origin   string
		referer  string
		wantCode int
	}{
		{"same_origin_post", http.MethodPost, "pam.acme.com.au", "https://pam.acme.com.au", "", http.StatusOK},
		{"cli_no_origin_or_referer", http.MethodPost, "pam.acme.com.au", "", "", http.StatusOK},
		{"cross_origin_get_allowed", http.MethodGet, "pam.acme.com.au", "https://evil.example", "", http.StatusOK},
		{"cross_origin_post_blocked", http.MethodPost, "pam.acme.com.au", "https://evil.example", "", http.StatusForbidden},
		{"prefix_spoof_origin_blocked", http.MethodPost, "pam.acme.com.au", "https://pam.acme.com.au.evil.example", "", http.StatusForbidden},
		{"null_sandbox_origin_blocked", http.MethodPost, "pam.acme.com.au", "null", "", http.StatusForbidden},
		{"javascript_scheme_origin_blocked", http.MethodDelete, "pam.acme.com.au", "javascript:alert(1)", "", http.StatusForbidden},
		{"cross_origin_referer_fallback_blocked", http.MethodPost, "pam.acme.com.au", "", "https://evil.example/phish", http.StatusForbidden},
		{"same_origin_referer_fallback_allowed", http.MethodPost, "pam.acme.com.au", "", "https://pam.acme.com.au/requests", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://"+tc.host+"/api/v1/requests", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("got HTTP %d want %d (body=%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}
