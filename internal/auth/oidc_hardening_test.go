package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
)

func TestSanitiseOIDCUpstreamErrorRedactsSecretsAndBodies(t *testing.T) {
	retErr := &oauth2.RetrieveError{
		Response:  &http.Response{StatusCode: http.StatusUnauthorized},
		ErrorCode: "invalid_client",
		Body:      []byte(`{"error":"invalid_client","client_secret":"SUPER_SECRET_ENTRA_VALUE"}`),
	}
	got := sanitiseOIDCUpstreamError(retErr)
	if strings.Contains(got, "SUPER_SECRET_ENTRA_VALUE") {
		t.Fatalf("RetrieveError body leaked into sanitised OIDC error: %q", got)
	}
	if !strings.Contains(got, "HTTP 401") || !strings.Contains(got, "invalid_client") {
		t.Fatalf("expected HTTP status and error code preserved, got %q", got)
	}

	urlErr := &url.Error{
		Op:  "Post",
		URL: "https://user:secret@login.microsoftonline.com/tenant/oauth2/v2.0/token?client_secret=LEAKED_QUERY",
		Err: errors.New("connection refused"),
	}
	gotURL := sanitiseOIDCUpstreamError(urlErr)
	if strings.Contains(gotURL, "LEAKED_QUERY") || strings.Contains(gotURL, "user:secret") {
		t.Fatalf("userinfo or query string leaked into sanitised OIDC URL error: %q", gotURL)
	}
	if !strings.Contains(gotURL, "https://login.microsoftonline.com/tenant/oauth2/v2.0/token") {
		t.Fatalf("expected clean scheme/host/path preserved, got %q", gotURL)
	}
}

func TestOIDCCallbackSanitisesDisplayNameAndRejectsMalformedClaimsAndCodes(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "hardening-k1"

	var currentClaims map[string]any
	var failTokenEndpoint bool
	var srvURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srvURL,
			"authorization_endpoint": srvURL + "/authorize",
			"token_endpoint":         srvURL + "/token",
			"jwks_uri":               srvURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": kid,
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if failTokenEndpoint {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"RAW_SECRET_DEBUG_BODY_DO_NOT_LEAK"}`))
			return
		}
		idToken := signTestRS256JWT(t, priv, kid, currentClaims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-access",
			"token_type":   "Bearer",
			"id_token":     idToken,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	client := NewOIDCClient(config.OIDCConfig{
		Issuer:       srvURL,
		ClientID:     "sliprail-hardening-test",
		ClientSecret: "secret-val",
		RedirectURL:  "http://127.0.0.1/api/v1/auth/oidc/callback",
	}, false, srv.Client())

	beginFlow := func() (state, nonce string, cookies []*http.Cookie) {
		rec := httptest.NewRecorder()
		authURL, err := client.BeginAuth(context.Background(), rec)
		if err != nil {
			t.Fatalf("BeginAuth: %v", err)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("parse authURL: %v", err)
		}
		return u.Query().Get("state"), u.Query().Get("nonce"), rec.Result().Cookies()
	}

	// 1. Oversized authorisation code is rejected before touching token endpoint.
	state, _, cookies := beginFlow()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state="+url.QueryEscape(state)+"&code="+strings.Repeat("a", 4097), nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	if _, err := client.HandleCallback(context.Background(), httptest.NewRecorder(), req); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected oversized code rejection, got %v", err)
	}

	// 2. Token endpoint failure scrubs raw upstream error body.
	failTokenEndpoint = true
	state, _, cookies = beginFlow()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=valid-code", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	_, err = client.HandleCallback(context.Background(), httptest.NewRecorder(), req)
	if err == nil || strings.Contains(err.Error(), "RAW_SECRET_DEBUG_BODY_DO_NOT_LEAK") {
		t.Fatalf("expected sanitised token exchange error without raw body, got %v", err)
	}
	failTokenEndpoint = false

	// 3. Control characters in display name are sanitised cleanly, and oversized names are bounded.
	state, nonce, cookies := beginFlow()
	currentClaims = map[string]any{
		"iss":   srvURL,
		"aud":   "sliprail-hardening-test",
		"sub":   "sub-clean-1",
		"email": "alice@acme.au",
		"name":  "Alice\r\nAdmin\x1b[31m " + strings.Repeat("X", 200),
		"nonce": nonce,
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=valid-code-2", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	ident, err := client.HandleCallback(context.Background(), httptest.NewRecorder(), req)
	if err != nil {
		t.Fatalf("HandleCallback with dirty name: %v", err)
	}
	if containsControlChars(ident.DisplayName) || len([]rune(ident.DisplayName)) > 120 {
		t.Fatalf("expected control-free bounded display name, got %q (len=%d)", ident.DisplayName, len([]rune(ident.DisplayName)))
	}

	// 4. Control characters in tid claim are rejected outright.
	state, nonce, cookies = beginFlow()
	currentClaims = map[string]any{
		"iss":   srvURL,
		"aud":   "sliprail-hardening-test",
		"sub":   "sub-bad-tid",
		"tid":   "tenant\r\ninjected",
		"email": "bob@acme.au",
		"nonce": nonce,
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(5 * time.Minute).Unix(),
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state="+url.QueryEscape(state)+"&code=valid-code-3", nil)
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	if _, err := client.HandleCallback(context.Background(), httptest.NewRecorder(), req); err == nil || !strings.Contains(err.Error(), "tenant claim is malformed") {
		t.Fatalf("expected malformed tenant claim rejection, got %v", err)
	}
}

func TestOIDCSignInLogsAccountCreationAndRoleChanges(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	id := OIDCIdentity{Subject: "sub-role", TenantID: "tenant-syd", Email: "casey@acme.au", DisplayName: "Casey", Role: RoleOperator}
	signIn := func(role Role) {
		t.Helper()
		id.Role = role
		if _, _, _, err := e.svc.UpsertOIDCUser(ctx, id, "10.0.0.5", "test"); err != nil {
			t.Fatalf("OIDC sign-in as %s: %v", role, err)
		}
	}
	events := func(action string) []audit.Event {
		t.Helper()
		out, err := e.audit.Query(ctx, audit.QueryFilter{Action: action, Limit: 10}, false)
		if err != nil {
			t.Fatalf("query %s: %v", action, err)
		}
		return out
	}

	signIn(RoleOperator)
	if got := events("user.created"); len(got) != 1 {
		t.Fatalf("expected first sign-in to log user.created, got %d events", len(got))
	}
	signIn(RoleOperator)
	if got := events("user.updated"); len(got) != 0 {
		t.Fatalf("a repeat sign-in with the same role must not log a change, got %+v", got)
	}

	signIn(RoleAdmin)
	got := events("user.updated")
	if len(got) != 1 || got[0].Severity != "high" ||
		!strings.Contains(got[0].DetailsJSON, `"previous_role":"operator"`) || !strings.Contains(got[0].DetailsJSON, `"new_role":"admin"`) {
		t.Fatalf("expected a high-severity record of the promotion, got %+v", got)
	}
	signIn(RoleAuditor)
	if got := events("user.updated"); len(got) != 2 {
		t.Fatalf("expected the demotion to be logged too, got %d events", len(got))
	}
}

// A change of groups can open or close access to a target, so it must be in the audit log.
func TestOIDCSignInStoresGroupsAndLogsChanges(t *testing.T) {
	ctx := context.Background()
	e := newLifecycleEnv(t, nil)
	id := OIDCIdentity{Subject: "sub-groups", Email: "dana@acme.au", Role: RoleOperator}
	signIn := func(leftOut bool, roles []string, groups ...string) *User {
		t.Helper()
		id.Groups, id.Roles, id.GroupsLeftOut = groups, roles, leftOut
		u, _, _, err := e.svc.UpsertOIDCUser(ctx, id, "10.0.0.5", "test")
		if err != nil {
			t.Fatal(err)
		}
		stored, err := e.svc.GetUserByID(ctx, u.ID)
		if err != nil || !slices.Equal(stored.Groups, u.Groups) {
			t.Fatalf("stored %q, returned %q, %v", stored.Groups, u.Groups, err)
		}
		return u
	}
	many := make([]string, 0, 700)
	for i := range 700 {
		many = append(many, fmt.Sprintf("g%03d", i))
	}
	if got := signIn(false, []string{"sliprail.dba"}, "  Database   Admins ", "Staff", "staff", "", "bad\x07name", strings.Repeat("x", 300)).Groups; !slices.Equal(got, []string{"Database Admins", "Staff", "sliprail.dba"}) {
		t.Fatalf("groups %q", got)
	}
	signIn(false, []string{"sliprail.dba"}, "Staff", "Database Admins") // the same, in another order
	signIn(true, nil, "Staff")
	events, err := e.audit.Query(ctx, audit.QueryFilter{Action: "user.updated", Limit: 10}, false)
	if err != nil || len(events) != 1 {
		t.Fatalf("want one change, got %d (%v)", len(events), err)
	}
	for _, want := range []string{`"groups_removed":["Database Admins","sliprail.dba"]`, `"groups_added":[]`, `"groups_left_out":true`} {
		if !strings.Contains(events[0].DetailsJSON, want) {
			t.Errorf("%s is missing from %s", want, events[0].DetailsJSON)
		}
	}
	if got := signIn(false, nil, many...).Groups; len(got) != maxGroups {
		t.Errorf("kept %d groups", len(got))
	}
}
