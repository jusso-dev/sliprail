package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
)

func doBearer(t *testing.T, srv http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode json: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+bearer)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestScopedReadOnlyAutomationAPITokens(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// 1. Operators must NOT be allowed to list or create automation tokens (403).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/tokens", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator listing tokens, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", opCk, map[string]any{
		"name":            "Unauthorized op token",
		"scopes":          []string{"audit:read"},
		"expires_in_days": 30,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator creating token, got %d", rec.Code)
	}

	// 2. Reject invalid scopes or lifetime > 365 days.
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Bad scope token",
		"scopes":          []string{"admin:write"},
		"expires_in_days": 30,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid scope, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Overlong token",
		"scopes":          []string{"audit:read"},
		"expires_in_days": 400,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >365d token, got %d", rec.Code)
	}

	// 3. Auditor mints a token scoped strictly to audit:read + compliance:read.
	createRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Sentinel AU Collector",
		"scopes":          []string{"audit:read", "compliance:read"},
		"expires_in_days": 30,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating token, got %d: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Token       auth.APIToken `json:"token"`
		BearerToken string        `json:"bearer_token"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created token: %v", err)
	}
	if !strings.HasPrefix(created.BearerToken, auth.TokenPrefix) || len(created.BearerToken) < 32 {
		t.Fatalf("unexpected raw bearer token format: %q", created.BearerToken)
	}
	if created.Token.Prefix != created.BearerToken[:12] {
		t.Fatalf("prefix mismatch: %q vs %q", created.Token.Prefix, created.BearerToken[:12])
	}

	handler := srv

	// 4. Permitted scoped GET routes succeed (200).
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/export?format=json", created.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit export with audit:read scope, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit verify with audit:read scope, got %d", rec.Code)
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/compliance/summary?days=30", created.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on compliance summary with compliance:read scope, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Missing scope (inventory:read) must fail closed with 403 and record auth.token_scope_denied!
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/targets", created.BearerToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/targets without inventory:read, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. All write operations and non-allowlisted endpoints must fail closed with 403!
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/targets", map[string]any{"name": "pwn"}},
		{http.MethodGet, "/api/v1/users", nil},
		{http.MethodGet, "/api/v1/tokens", nil},
		{http.MethodPost, "/api/v1/tokens", map[string]any{"name": "escalate", "scopes": []string{"audit:read"}}},
		{http.MethodGet, "/api/v1/sessions/connect/ssh?grant_id=fake", nil},
		{http.MethodGet, "/api/v1/sessions/ses-123/watch", nil},
	} {
		rec := doBearer(t, handler, tc.method, tc.path, created.BearerToken, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s with scoped read-only token, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Even a token holding sessions:read MUST still be blocked (403) from interactive connect/watch routes!
	sesTokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", adminCk, map[string]any{
		"name":            "SIEM Session Collector",
		"scopes":          []string{"sessions:read"},
		"expires_in_days": 7,
	})
	var sesTok struct {
		BearerToken string `json:"bearer_token"`
	}
	_ = json.Unmarshal(sesTokRec.Body.Bytes(), &sesTok)
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/sessions", sesTok.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/sessions with sessions:read, got %d", rec.Code)
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/sessions/connect/ssh?grant_id=fake", sesTok.BearerToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/sessions/connect/ssh even with sessions:read, got %d", rec.Code)
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/sessions/ses-123/watch", sesTok.BearerToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/v1/sessions/ses-123/watch even with sessions:read, got %d", rec.Code)
	}

	// Verify audit trail recorded auth.token_scope_denied and token.created.
	events, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: "auth.token_scope_denied"}, true)
	if err != nil || len(events) == 0 {
		t.Fatalf("expected auth.token_scope_denied audit events, got err=%v count=%d", err, len(events))
	}

	// 7. Listing tokens shows last_used_at populated and NEVER exposes the raw secret.
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/tokens", adminCk, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing tokens, got %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), created.BearerToken) {
		t.Fatalf("SECURITY FAILURE: raw bearer token leaked in list response!")
	}
	var listOut struct {
		Tokens []auth.APIToken `json:"tokens"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	if len(listOut.Tokens) != 2 {
		t.Fatalf("expected 2 tokens in list, got %+v", listOut.Tokens)
	}
	foundUsed := false
	for _, tok := range listOut.Tokens {
		if tok.ID == created.Token.ID && tok.LastUsedAt != "" {
			foundUsed = true
		}
	}
	if !foundUsed {
		t.Fatalf("expected token %s to have last_used_at populated, got %+v", created.Token.ID, listOut.Tokens)
	}

	// 8. Disabling the token owner immediately invalidates their automation tokens (401).
	disableRec := doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+created.Token.CreatedByID, adminCk, map[string]any{"enabled": false})
	if disableRec.Code != http.StatusOK {
		t.Fatalf("disable auditor failed: %d %s", disableRec.Code, disableRec.Body.String())
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when token owner is disabled, got %d", rec.Code)
	}

	// Re-enable owner and verify demoting the auditor to operator ALSO immediately invalidates their automation token (401)!
	doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+created.Token.CreatedByID, adminCk, map[string]any{"enabled": true})
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after owner re-enabled, got %d", rec.Code)
	}
	demoteRec := doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+created.Token.CreatedByID, adminCk, map[string]any{"role": "operator"})
	if demoteRec.Code != http.StatusOK {
		t.Fatalf("demote auditor failed: %d %s", demoteRec.Code, demoteRec.Body.String())
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately after token owner demoted to operator, got %d", rec.Code)
	}
	// Restore auditor role so we can verify explicit revocation cleanly.
	doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+created.Token.CreatedByID, adminCk, map[string]any{"role": "auditor"})
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after auditor role restored, got %d", rec.Code)
	}

	// 9. Explicit revocation immediately returns 401 and rejects duplicate revocation to preserve immutable revoked_at.
	revRec := doJSON(t, srv, http.MethodDelete, "/api/v1/tokens/"+created.Token.ID, adminCk, nil)
	if revRec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking token, got %d: %s", revRec.Code, revRec.Body.String())
	}
	dupRevRec := doJSON(t, srv, http.MethodDelete, "/api/v1/tokens/"+created.Token.ID, adminCk, nil)
	if dupRevRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate revocation of already-revoked token, got %d: %s", dupRevRec.Code, dupRevRec.Body.String())
	}
	if rec := doBearer(t, handler, http.MethodGet, "/api/v1/audit/verify", created.BearerToken, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately after token revocation, got %d", rec.Code)
	}

	// 10. Audit hash chain must remain cryptographically valid throughout.
	ver, err := srv.Audit.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain verification failed: valid=%v err=%v", ver.Valid, err)
	}
}
