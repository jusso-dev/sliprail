package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPrometheusMetricsAuthAndExposition(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	srv.Cfg.MetricsToken = "prom-scrape-secret-token"
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	auditorCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// Seed a target, break-glass request, and flagged command so gauges are non-zero.
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":              "syd-metrics-t0",
		"protocol":          "ssh",
		"hostname":          "10.0.0.5",
		"eam_tier":          0,
		"allow_break_glass": true,
	})
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	bgRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"ticket_ref":       "INC-2026-4411",
		"reason":           "Emergency metrics validation outage response",
	})
	if bgRec.Code != http.StatusCreated {
		t.Fatalf("break-glass failed: %d %s", bgRec.Code, bgRec.Body.String())
	}
	var bgOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(bgRec.Body.Bytes(), &bgOut)

	_, _ = srv.PAM.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-metrics-1",
		GrantID:    bgOut.Request.ID,
		TargetID:   tgtOut.Target.ID,
		TargetName: tgtOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     bgOut.Request.RequesterID,
		UserEmail:  bgOut.Request.RequesterEmail,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(time.Now().UTC().Add(10 * time.Minute)),
	})
	_ = srv.PAM.RecordCommand(ctx, "ses-metrics-1", 1, 0.5, "cat /etc/shadow", false, true, "Sensitive credential store access")

	// 1. Unauthenticated request -> 401.
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated /metrics, got %d", unauthRec.Code)
	}

	// 2. Wrong bearer token -> 401.
	badTokReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	badTokReq.Header.Set("Authorization", "Bearer wrong-token")
	badTokRec := httptest.NewRecorder()
	srv.ServeHTTP(badTokRec, badTokReq)
	if badTokRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong bearer token, got %d", badTokRec.Code)
	}
	if wwwAuth := badTokRec.Header().Get("WWW-Authenticate"); !strings.Contains(wwwAuth, "Bearer") {
		t.Fatalf("expected RFC 6750 WWW-Authenticate Bearer header on 401 /metrics, got %q", wwwAuth)
	}

	// 3. Operator cookie -> 403.
	opReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	opReq.AddCookie(opCk)
	opRec := httptest.NewRecorder()
	srv.ServeHTTP(opRec, opReq)
	if opRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator /metrics, got %d", opRec.Code)
	}

	// 4. Auditor cookie -> 200.
	audReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	audReq.AddCookie(auditorCk)
	audRec := httptest.NewRecorder()
	srv.ServeHTTP(audRec, audReq)
	if audRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor /metrics, got %d", audRec.Code)
	}

	// 5. Valid Prometheus Bearer token -> 200 with expected Prometheus exposition metrics.
	tokReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	tokReq.Header.Set("Authorization", "Bearer prom-scrape-secret-token")
	tokRec := httptest.NewRecorder()
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid bearer token, got %d", tokRec.Code)
	}
	if ct := tokRec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("expected text/plain content type, got %q", ct)
	}
	if tokRec.Header().Get("Cache-Control") != "no-store" || tokRec.Header().Get("Pragma") != "no-cache" || tokRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected strict no-store/nosniff headers on /metrics, got Cache-Control=%q Pragma=%q XCTO=%q",
			tokRec.Header().Get("Cache-Control"), tokRec.Header().Get("Pragma"), tokRec.Header().Get("X-Content-Type-Options"))
	}
	body := tokRec.Body.String()
	for _, want := range []string{
		`sliprail_targets_total{protocol="ssh",eam_tier="0"} 1`,
		`sliprail_break_glass_unreviewed_total 1`,
		`sliprail_requests_pending_overdue_total 0`,
		`sliprail_sessions_active 1`,
		`sliprail_commands_total 1`,
		`sliprail_commands_flagged_total 1`,
		`sliprail_audit_chain_valid 1`,
		`sliprail_accounts_locked_total 0`,
		`sliprail_ssh_ca_initialised 0`,
		`sliprail_ssh_ca_certs_issued_total 0`,
		`sliprail_ssh_ca_revoked_certs_total 0`,
		`sliprail_db_schema_version 24`,
		`sliprail_db_bytes `,
		`sliprail_db_integrity_ok 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /metrics to contain %q, got:\n%s", want, body)
		}
	}

	// 6. Verify audit severity filtering returns critical break-glass events cleanly.
	critRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit?severity=critical&outcome=success", auditorCk, nil)
	if critRec.Code != http.StatusOK {
		t.Fatalf("expected 200 filtering audit by severity, got %d", critRec.Code)
	}
	var critOut struct {
		Events []audit.Event `json:"events"`
	}
	_ = json.Unmarshal(critRec.Body.Bytes(), &critOut)
	if len(critOut.Events) == 0 {
		t.Fatalf("expected at least 1 critical audit event (break-glass invocation)")
	}
	for _, ev := range critOut.Events {
		if ev.Severity != "critical" || ev.Outcome != "success" {
			t.Fatalf("severity/outcome filter leaked non-matching event: %+v", ev)
		}
	}

	// 7. Verify RFC 7235 case-insensitive bearer scheme and Prometheus 0.0.4 label escaping on DataResidency.
	srv.Cfg.DataResidency = "Sydney \"AU\" \\ Café\nLine2"
	ciReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	ciReq.Header.Set("Authorization", "bearer prom-scrape-secret-token")
	ciRec := httptest.NewRecorder()
	srv.ServeHTTP(ciRec, ciReq)
	if ciRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for lowercase bearer scheme, got %d", ciRec.Code)
	}
	ciBody := ciRec.Body.String()
	wantLabel := `data_residency="Sydney \"AU\" \\ Café\nLine2"`
	if !strings.Contains(ciBody, wantLabel) {
		t.Fatalf("expected Prometheus-safe escaped label %s in /metrics output:\n%s", wantLabel, ciBody)
	}

	// 8. Corrupt global_freeze JSON must fail closed to sliprail_system_frozen 1 in Prometheus output.
	if _, err := st.DB().ExecContext(ctx, `INSERT OR REPLACE INTO system_settings (key, value_json, updated_at, updated_by) VALUES ('global_freeze', '{corrupt', '2026-12-25T00:00:00Z', 'test')`); err != nil {
		t.Fatalf("inject corrupt freeze state: %v", err)
	}
	frzReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	frzReq.Header.Set("Authorization", "Bearer prom-scrape-secret-token")
	frzRec := httptest.NewRecorder()
	srv.ServeHTTP(frzRec, frzReq)
	if frzRec.Code != http.StatusOK || !strings.Contains(frzRec.Body.String(), "sliprail_system_frozen 1\n") {
		t.Fatalf("expected corrupt freeze state to fail closed as sliprail_system_frozen 1, got code=%d:\n%s", frzRec.Code, frzRec.Body.String())
	}

	// 9. Prometheus label values must escape quotes/newlines and strip NUL/C0 control characters.
	srv.Cfg.DataResidency = "Australia\x00\x1b[31m (Sydney)\"\\\nline2"
	lblReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	lblReq.Header.Set("Authorization", "Bearer prom-scrape-secret-token")
	lblRec := httptest.NewRecorder()
	srv.ServeHTTP(lblRec, lblReq)
	if lblRec.Code != http.StatusOK {
		t.Fatalf("metrics label test failed: %d", lblRec.Code)
	}
	lblBody := lblRec.Body.String()
	if strings.ContainsAny(lblBody, "\x00\x1b") {
		t.Fatalf("Prometheus metrics leaked NUL or ESC control byte:\n%s", lblBody)
	}
	if !strings.Contains(lblBody, `data_residency="Australia[31m (Sydney)\"\\\nline2"`) {
		t.Fatalf("expected escaped Prometheus data_residency label, got:\n%s", lblBody)
	}
}
