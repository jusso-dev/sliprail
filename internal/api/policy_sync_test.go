package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestDeclarativeCommandPolicyGitOpsExportAndImport(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. RBAC checks: operator denied export & import; auditor allowed export, denied import.
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/policies/commands/export", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator policy export, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/policies/commands/import", audCk, map[string]any{
		"policies": []map[string]any{{"name": "p1", "pattern": "foo", "action": "alert", "reason": "test"}},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor policy import, got %d", rec.Code)
	}

	// 2. Scoped inventory:read automation token can export policies read-only.
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "GitOps Policy Reader",
		"scopes":          []string{"inventory:read"},
		"expires_in_days": 30,
	})
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("create token failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokOut struct {
		BearerToken string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/commands/export", nil)
	req.Header.Set("Authorization", "Bearer "+tokOut.BearerToken)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for inventory:read token exporting policies, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Invalid regex fails all-or-nothing without creating the valid sibling rule.
	badRec := doJSON(t, srv, http.MethodPost, "/api/v1/policies/commands/import", adminCk, map[string]any{
		"policies": []map[string]any{
			{"name": "valid-sibling", "pattern": `(?i)\bdrop\s+table\b`, "action": "kill", "reason": "No DROP TABLE", "max_eam_tier": 0},
			{"name": "broken-regex", "pattern": "[unclosed", "action": "alert", "reason": "Invalid RE2"},
		},
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid regex in bundle, got %d: %s", badRec.Code, badRec.Body.String())
	}
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/policies/commands", adminCk, nil)
	if strings.Contains(listRec.Body.String(), "valid-sibling") {
		t.Fatalf("invalid batch must not partially persist valid-sibling")
	}

	// 4. Dry-run preview calculates diff without mutating DB.
	bundlePayload := map[string]any{
		"policies": []map[string]any{
			{"name": "no-drop-db", "pattern": `(?i)\bdrop\s+database\b`, "action": "kill", "reason": "Block database drop", "max_eam_tier": 0},
			{"name": "audit-iptables", "pattern": `\biptables\b`, "action": "alert", "reason": "Flag firewall rule change", "max_eam_tier": 1},
		},
	}
	dryRec := doJSON(t, srv, http.MethodPost, "/api/v1/policies/commands/import?dry_run=true", adminCk, bundlePayload)
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry-run import failed: %d %s", dryRec.Code, dryRec.Body.String())
	}
	var dryOut struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	_ = json.Unmarshal(dryRec.Body.Bytes(), &dryOut)
	if !dryOut.Result.DryRun || len(dryOut.Result.Created) != 2 || len(dryOut.Result.Updated) != 0 {
		t.Fatalf("unexpected dry-run result: %+v", dryOut.Result)
	}
	afterDryList := doJSON(t, srv, http.MethodGet, "/api/v1/policies/commands", adminCk, nil)
	if strings.Contains(afterDryList.Body.String(), "no-drop-db") {
		t.Fatalf("dry-run must not mutate database")
	}

	// 5. Apply import -> creates 2 rules, then re-import with 1 modified + 1 new -> updates 1, creates 1.
	applyRec := doJSON(t, srv, http.MethodPost, "/api/v1/policies/commands/import", adminCk, bundlePayload)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("apply import failed: %d %s", applyRec.Code, applyRec.Body.String())
	}
	var applyOut struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	_ = json.Unmarshal(applyRec.Body.Bytes(), &applyOut)
	if applyOut.Result.DryRun || len(applyOut.Result.Created) != 2 || len(applyOut.Result.Updated) != 0 {
		t.Fatalf("unexpected apply result: %+v", applyOut.Result)
	}

	updateRec := doJSON(t, srv, http.MethodPost, "/api/v1/policies/commands/import", adminCk, map[string]any{
		"policies": []map[string]any{
			{"name": "no-drop-db", "pattern": `(?i)\bdrop\s+(database|schema)\b`, "action": "kill", "reason": "Block database/schema drop", "max_eam_tier": 1},
			{"name": "no-base64-exfil", "pattern": `base64\s+.*\|\s*curl`, "action": "kill", "reason": "Block piped base64 exfiltration", "max_eam_tier": 2},
		},
	})
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update import failed: %d %s", updateRec.Code, updateRec.Body.String())
	}
	var updateOut struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	_ = json.Unmarshal(updateRec.Body.Bytes(), &updateOut)
	if len(updateOut.Result.Updated) != 1 || updateOut.Result.Updated[0] != "no-drop-db" || len(updateOut.Result.Created) != 1 {
		t.Fatalf("unexpected idempotent update result: %+v", updateOut.Result)
	}

	// 6. Export bundle verifies round-trip integrity and audit log records policies.command_imported.
	expRec := doJSON(t, srv, http.MethodGet, "/api/v1/policies/commands/export?download=1", audCk, nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export failed: %d", expRec.Code)
	}
	if !strings.Contains(expRec.Header().Get("Content-Disposition"), "sliprail-command-policies.json") {
		t.Fatalf("expected attachment filename header, got %q", expRec.Header().Get("Content-Disposition"))
	}
	var bundle pam.CommandPolicyExportBundle
	if err := json.Unmarshal(expRec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("unmarshal export bundle: %v", err)
	}
	if bundle.SchemaVersion != 1 || len(bundle.Policies) != 3 {
		t.Fatalf("expected 3 exported policies, got %+v", bundle)
	}
	auditRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit?action=policies.command_imported", audCk, nil)
	if !strings.Contains(auditRec.Body.String(), "policies.command_imported") || !strings.Contains(auditRec.Body.String(), "no-base64-exfil") {
		t.Fatalf("expected policies.command_imported audit entry, got %s", auditRec.Body.String())
	}
}
