package api_test

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestComplianceExportCSVHTTPAndRBAC(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	opCookie := loginDemo(t, srv, "alice.operator@acme.demo")
	audCookie := loginDemo(t, srv, "dave.auditor@acme.demo")

	// Operator must be forbidden from exporting compliance controls CSV.
	opReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=csv&days=30", nil)
	opReq.AddCookie(opCookie)
	opRec := httptest.NewRecorder()
	srv.ServeHTTP(opRec, opReq)
	if opRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator compliance CSV export, got %d", opRec.Code)
	}

	// Auditor receives valid formula-safe CSV matrix.
	audReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=csv&days=30", nil)
	audReq.AddCookie(audCookie)
	audRec := httptest.NewRecorder()
	srv.ServeHTTP(audRec, audReq)
	if audRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor compliance CSV export, got %d: %s", audRec.Code, audRec.Body.String())
	}
	if ct := audRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("expected text/csv content type, got %q", ct)
	}
	rows, err := csv.NewReader(strings.NewReader(audRec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse exported CSV: %v", err)
	}
	if len(rows) < 10 {
		t.Fatalf("expected header + E8/ISM control rows, got %d rows", len(rows))
	}
	if rows[0][5] != "control_id" || rows[1][5] != "ISM-1507" {
		t.Fatalf("unexpected CSV structure: header=%+v first=%+v", rows[0], rows[1])
	}
}
