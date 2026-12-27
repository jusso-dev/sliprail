package compliance_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestComplianceExportEndpointsAndRBAC(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "comp-api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://localhost:8080",
		OrgName:       "Acme IT Compliance Test",
		DataResidency: "Australia (Sydney)",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)
	srv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, compSvc.RegisterRoutes)

	login := func(email string) *http.Cookie {
		body, _ := json.Marshal(map[string]string{"email": email})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/demo", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == auth.SessionCookieName {
				return ck
			}
		}
		t.Fatalf("missing cookie for %s", email)
		return nil
	}

	opCookie := login("alice.operator@acme.demo")
	audCookie := login("dave.auditor@acme.demo")

	// Operators cannot export compliance packs (RBAC 403).
	reqOp := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=json&days=30", nil)
	reqOp.AddCookie(opCookie)
	recOp := httptest.NewRecorder()
	srv.ServeHTTP(recOp, reqOp)
	if recOp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator exporting compliance, got %d", recOp.Code)
	}

	// Auditors can export JSON evidence pack.
	reqJSON := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=json&days=30", nil)
	reqJSON.AddCookie(audCookie)
	recJSON := httptest.NewRecorder()
	srv.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != http.StatusOK {
		t.Fatalf("expected 200 for JSON compliance export, got %d", recJSON.Code)
	}
	var pack compliance.EvidencePack
	if err := json.Unmarshal(recJSON.Body.Bytes(), &pack); err != nil {
		t.Fatalf("decode JSON compliance export: %v", err)
	}
	if pack.Organisation != "Acme IT Compliance Test" || len(pack.Requirements) < 25 {
		t.Fatalf("unexpected compliance pack: %+v", pack)
	}

	// The same evidence can be asked for under the other framework, and an unknown one is refused.
	for framework, want := range map[string]int{"asd-essentials": http.StatusOK, "ESSENTIAL-EIGHT": http.StatusOK, "nist": http.StatusBadRequest} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/summary?framework="+framework, nil)
		req.AddCookie(audCookie)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("framework %s: got %d, want %d", framework, rec.Code, want)
		}
		if framework == "asd-essentials" && strings.Contains(rec.Body.String(), "maturity_level") {
			t.Error("ASD Essentials has no maturity levels, but the answer has one")
		}
	}

	// Auditors can export printable HTML evidence report.
	reqHTML := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=html&days=30", nil)
	reqHTML.AddCookie(audCookie)
	recHTML := httptest.NewRecorder()
	srv.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK || !strings.Contains(recHTML.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 text/html for HTML compliance export, got %d", recHTML.Code)
	}
	if !strings.Contains(recHTML.Body.String(), "Acme IT Compliance Test") {
		t.Fatalf("HTML compliance export missing organisation name")
	}

	// Verify compliance.exported audit events were recorded and chain is intact.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "compliance.exported", Limit: 10}, false)
	if err != nil || len(events) != 2 {
		t.Fatalf("expected 2 compliance.exported audit events, got %d (err=%v)", len(events), err)
	}
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("expected intact audit hash chain, got %+v", ver)
	}
}
