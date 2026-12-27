package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
)

func TestSecurityHeadersCSPHSTSAndRequestIDCorrelation(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	// 1. Standard HTTP request gets generated X-Request-ID, strict CSP, COOP/CORP, and NO HSTS on plain HTTP.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status=%d", rec.Code)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatalf("expected generated X-Request-ID header")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "object-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("unexpected default CSP: %q", csp)
	}
	if rec.Header().Get("Cross-Origin-Opener-Policy") != "same-origin" || rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("missing COOP/CORP headers: %+v", rec.Header())
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("did not expect HSTS header on plain HTTP dev config")
	}

	// 2. Safe inbound X-Request-ID is preserved; unsafe/injected header is replaced with a fresh UUID.
	reqSafe := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqSafe.Header.Set("X-Request-ID", "trace-au-2026_01")
	recSafe := httptest.NewRecorder()
	srv.ServeHTTP(recSafe, reqSafe)
	if got := recSafe.Header().Get("X-Request-ID"); got != "trace-au-2026_01" {
		t.Fatalf("expected safe X-Request-ID preserved, got %q", got)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqBad.Header.Set("X-Request-ID", "bad<script>id\r\n")
	recBad := httptest.NewRecorder()
	srv.ServeHTTP(recBad, reqBad)
	if got := recBad.Header().Get("X-Request-ID"); got == "" || strings.Contains(got, "script") {
		t.Fatalf("expected unsafe X-Request-ID replaced cleanly, got %q", got)
	}

	// 3. Printable HTML compliance report gets dedicated hash-pinned report CSP with zero 'unsafe-inline' scripts.
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	htmlReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=html&days=30", nil)
	htmlReq.AddCookie(audCk)
	htmlRec := httptest.NewRecorder()
	srv.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusOK {
		t.Fatalf("html export status=%d", htmlRec.Code)
	}
	reportCSP := htmlRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(reportCSP, "default-src 'none'") || !strings.Contains(reportCSP, "object-src 'none'") {
		t.Fatalf("expected isolated report CSP on HTML compliance report, got %q", reportCSP)
	}
	if strings.Contains(reportCSP, "script-src 'unsafe-inline'") {
		t.Fatalf("report CSP must not permit script-src 'unsafe-inline': %q", reportCSP)
	}
	htmlBody := htmlRec.Body.String()
	if strings.Contains(htmlBody, "onclick=") {
		t.Fatalf("HTML compliance report must not use inline onclick event attributes")
	}
	startIdx := strings.Index(htmlBody, "<script>")
	endIdx := strings.Index(htmlBody, "</script>")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("expected single print-handler <script> block in HTML compliance report")
	}
	scriptBody := htmlBody[startIdx+len("<script>") : endIdx]
	scriptSum := sha256.Sum256([]byte(scriptBody))
	wantHashDirective := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(scriptSum[:]) + "'"
	if !strings.Contains(reportCSP, wantHashDirective) {
		t.Fatalf("report CSP hash mismatch: want %q in %q", wantHashDirective, reportCSP)
	}

	// 4. HSTS activates automatically when CookieSecure=true or HTTPS BaseURL is configured.
	srv.Cfg.CookieSecure = true
	srv.Cfg.BaseURL = "https://pam.acmeit.au"
	httpsSrv := api.NewServer(srv.Cfg, st, srv.Audit, srv.Auth, srv.Broker, srv.PAM)
	hRec := httptest.NewRecorder()
	httpsSrv.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hsts := hRec.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=31536000") {
		t.Fatalf("expected HSTS header in HTTPS/CookieSecure mode, got %q", hsts)
	}
}

func TestDecodeJSONRejectsTrailingSmugglingAndAuditExportValidatesFormatFirst(t *testing.T) {
	// 1. Single valid JSON object decodes cleanly.
	var payload struct {
		Email string `json:"email"`
	}
	okReq := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"email":"alice@acme.au"}  `))
	if err := api.DecodeJSON(okReq, &payload); err != nil || payload.Email != "alice@acme.au" {
		t.Fatalf("expected clean single JSON object to decode, got err=%v payload=%+v", err, payload)
	}

	// 2. Concatenated trailing JSON object must be rejected (defeats HTTP JSON smuggling).
	smuggleReq := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"email":"alice@acme.au"}{"email":"admin@acme.au"}`))
	if err := api.DecodeJSON(smuggleReq, &payload); err == nil {
		t.Fatalf("expected concatenated trailing JSON payload to fail DecodeJSON")
	}

	// 3. Invalid audit export format must return 400 WITHOUT recording a phantom audit.exported success event.
	srv, st := setupTestServer(t)
	defer st.Close()
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	before, _ := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "audit.exported", Limit: 20}, false)
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=xml", nil)
	badReq.AddCookie(audCk)
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported export format, got %d: %s", badRec.Code, badRec.Body.String())
	}
	after, _ := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "audit.exported", Limit: 20}, false)
	if len(after) != len(before) {
		t.Fatalf("invalid audit export format wrote a phantom audit.exported event (before=%d after=%d)", len(before), len(after))
	}
}

func TestRateLimitingOnSelfServicePasswordAndMFAEndpoints(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	// Create fresh operator so rate limits don't collide with other demo personas.
	ctx := context.Background()
	op, err := srv.Auth.CreateLocalUser(ctx, "rl-op@acme.au", "Rate Limit Op", "operator", "quokka-cassowary-teapot")
	if err != nil {
		t.Fatalf("create local user: %v", err)
	}
	_, tok, _, err := srv.Auth.AuthenticateLocal(ctx, op.Email, "quokka-cassowary-teapot", "10.99.0.1", "test")
	if err != nil {
		t.Fatalf("login local user: %v", err)
	}
	ck := &http.Cookie{Name: "sliprail_session", Value: tok}

	// 1. Repeated wrong current_password attempts on /api/v1/auth/change-password must hit HTTP 429 + Retry-After!
	var hit429 bool
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/change-password", strings.NewReader(`{"current_password":"WrongPassword!","new_password":"NextStrongPassword!2"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "10.99.0.1:41000"
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429 response")
			}
			hit429 = true
			break
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401 or 429, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if !hit429 {
		t.Fatalf("expected /api/v1/auth/change-password brute-force attempts to trigger HTTP 429")
	}

	// 2. Repeated wrong 6-digit TOTP attempts on /api/v1/auth/mfa/confirm must also hit HTTP 429 + Retry-After!
	op2, err := srv.Auth.CreateLocalUser(ctx, "rl-mfa@acme.au", "Rate Limit MFA", "operator", "quokka-cassowary-teapot")
	if err != nil {
		t.Fatalf("create local user 2: %v", err)
	}
	_, tok2, _, err := srv.Auth.AuthenticateLocal(ctx, op2.Email, "quokka-cassowary-teapot", "10.99.0.2", "test")
	if err != nil {
		t.Fatalf("login local user 2: %v", err)
	}
	ck2 := &http.Cookie{Name: "sliprail_session", Value: tok2}
	if _, err := srv.Auth.BeginTOTPEnrolment(ctx, op2); err != nil {
		t.Fatalf("begin totp enrolment: %v", err)
	}
	var mfa429 bool
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/confirm", strings.NewReader(`{"code":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "10.99.0.2:41001"
		req.AddCookie(ck2)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on MFA 429 response")
			}
			mfa429 = true
			break
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("mfa attempt %d: expected 400 or 429, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if !mfa429 {
		t.Fatalf("expected /api/v1/auth/mfa/confirm brute-force attempts to trigger HTTP 429")
	}
}
