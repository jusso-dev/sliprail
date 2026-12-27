package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestBulkRequestDecisionEnforcesSeparationOfDutiesAndPartialResults(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")

	// Seed a target requiring 1 approval.
	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-bulk-triage-01",
		"protocol":             "ssh",
		"hostname":             "10.20.9.10",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             1,
		"max_duration_minutes": 30,
		"require_approval":     true,
		"approvals_required":   1,
		"require_ticket":       false,
	})
	if tRec.Code != http.StatusCreated {
		t.Fatalf("create target failed: %d %s", tRec.Code, tRec.Body.String())
	}
	var tOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tOut)

	mkReq := func(ck *http.Cookie, reason string) string {
		rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", ck, map[string]any{
			"target_id":        tOut.Target.ID,
			"duration_minutes": 15,
			"reason":           reason,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create request %q failed: %d %s", reason, rec.Code, rec.Body.String())
		}
		var out struct {
			Request pam.AccessRequest `json:"request"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Request.ID
	}

	r1 := mkReq(opCk, "Alice batch check 1")
	r2 := mkReq(opCk, "Alice batch check 2")
	bobOwn := mkReq(appCk, "Bob own request")

	// 1. Operator must be denied (403).
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/bulk-decision", opCk, map[string]any{
		"ids":      []string{r1},
		"decision": "approve",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator bulk decision, got %d", rec.Code)
	}

	// 2. Invalid decision or whitespace-only IDs return 400.
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/bulk-decision", appCk, map[string]any{
		"ids":      []string{r1},
		"decision": "invalid",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid bulk decision, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/bulk-decision", appCk, map[string]any{
		"ids":      []string{"", "   "},
		"decision": "approve",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for whitespace-only bulk IDs, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Bob bulk-approves r1, r2, and bobOwn -> r1 & r2 succeed, bobOwn MUST fail separation of duties!
	bulkRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/bulk-decision", appCk, map[string]any{
		"ids":      []string{r1, r2, bobOwn, r1}, // duplicate r1 deduplicated cleanly
		"decision": "approve",
		"note":     "Bulk approved for evening change window",
	})
	if bulkRec.Code != http.StatusOK {
		t.Fatalf("bulk approve failed: %d %s", bulkRec.Code, bulkRec.Body.String())
	}
	var bulkOut struct {
		Decision  string              `json:"decision"`
		Succeeded []pam.AccessRequest `json:"succeeded"`
		Failed    []struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"failed"`
	}
	if err := json.Unmarshal(bulkRec.Body.Bytes(), &bulkOut); err != nil {
		t.Fatalf("decode bulk out: %v", err)
	}
	if len(bulkOut.Succeeded) != 2 || len(bulkOut.Failed) != 1 || bulkOut.Failed[0].ID != bobOwn {
		t.Fatalf("expected 2 succeeded and 1 self-approval failure (%s), got %+v", bobOwn, bulkOut)
	}

	// 4. Admin bulk-denies bobOwn plus a fresh request cleanly.
	r3 := mkReq(opCk, "Alice batch deny candidate")
	denyRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/bulk-decision", adminCk, map[string]any{
		"ids":      []string{bobOwn, r3},
		"decision": "deny",
		"note":     "Change freeze applied",
	})
	if denyRec.Code != http.StatusOK {
		t.Fatalf("bulk deny failed: %d %s", denyRec.Code, denyRec.Body.String())
	}
	var denyOut struct {
		Succeeded []pam.AccessRequest `json:"succeeded"`
		Failed    []any               `json:"failed"`
	}
	_ = json.Unmarshal(denyRec.Body.Bytes(), &denyOut)
	if len(denyOut.Succeeded) != 2 || len(denyOut.Failed) != 0 {
		t.Fatalf("expected 2 denied and 0 failed, got %+v", denyOut)
	}
	for _, r := range denyOut.Succeeded {
		if r.Status != pam.RequestDenied {
			t.Fatalf("expected denied status for %s, got %s", r.ID, r.Status)
		}
	}
}
