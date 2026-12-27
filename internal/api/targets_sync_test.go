package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestDeclarativeTargetInventoryExportAndDryRunImport(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// Seed one target initially.
	doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-gitops-01",
		"protocol":             "ssh",
		"hostname":             "10.50.0.10",
		"port":                 22,
		"eam_tier":             1,
		"max_duration_minutes": 30,
	})

	// 1. RBAC: operator forbidden from export/import; auditor can export (200) but not import (403).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/targets/export", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator export, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/targets/export", audCk, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor export, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/import", audCk, map[string]any{"targets": []any{}}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor import, got %d", rec.Code)
	}

	// Scoped read-only inventory:read automation token can export (200) but cannot import (403)!
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "GitOps Drift Auditor",
		"scopes":          []string{"inventory:read"},
		"expires_in_days": 30,
	})
	var tokOut struct {
		BearerToken string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)
	if rec := doBearer(t, srv, http.MethodGet, "/api/v1/targets/export", tokOut.BearerToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 exporting targets with inventory:read token, got %d", rec.Code)
	}
	if rec := doBearer(t, srv, http.MethodPost, "/api/v1/targets/import", tokOut.BearerToken, map[string]any{"targets": []any{}}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 importing targets with read-only token, got %d", rec.Code)
	}

	// 2. Dry-run import: 1 update + 1 create -> returns diff WITHOUT mutating DB!
	payload := map[string]any{
		"targets": []map[string]any{
			{
				"name":                 "syd-gitops-01",
				"protocol":             "ssh",
				"hostname":             "10.50.0.11",
				"port":                 22,
				"eam_tier":             1,
				"allowed_cidrs":        "10.0.0.0/8",
				"exclusive_session":    true,
				"max_duration_minutes": 45,
			},
			{
				"name":                 "mel-gitops-02",
				"protocol":             "rdp",
				"hostname":             "10.60.0.20",
				"port":                 3389,
				"eam_tier":             0,
				"approvals_required":   2,
				"max_duration_minutes": 30,
			},
		},
	}
	dryRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/import?dry_run=true", adminCk, payload)
	if dryRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for dry-run import, got %d: %s", dryRec.Code, dryRec.Body.String())
	}
	var dryOut struct {
		Result pam.TargetImportResult `json:"result"`
	}
	_ = json.Unmarshal(dryRec.Body.Bytes(), &dryOut)
	if !dryOut.Result.DryRun || len(dryOut.Result.Created) != 1 || len(dryOut.Result.Updated) != 1 {
		t.Fatalf("unexpected dry-run diff: %+v", dryOut.Result)
	}
	targetsAfterDry, _ := srv.PAM.ListTargets(ctx)
	if len(targetsAfterDry) != 1 {
		t.Fatalf("dry-run mutated database: expected 1 target, got %d", len(targetsAfterDry))
	}

	// 3. Invalid batch (bad CIDR) must fail all-or-nothing with 400 and zero writes!
	badRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/import", adminCk, map[string]any{
		"targets": []map[string]any{
			{"name": "valid-should-not-write", "protocol": "ssh", "hostname": "10.0.0.1", "port": 22, "eam_tier": 1},
			{"name": "bad-cidr-entry", "protocol": "ssh", "hostname": "10.0.0.2", "port": 22, "eam_tier": 1, "allowed_cidrs": "not-a-cidr"},
		},
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid import batch, got %d", badRec.Code)
	}
	targetsAfterBad, _ := srv.PAM.ListTargets(ctx)
	if len(targetsAfterBad) != 1 {
		t.Fatalf("all-or-nothing validation failed: expected 1 target, got %d", len(targetsAfterBad))
	}

	// 4. Real apply import creates mel-gitops-02 and updates syd-gitops-01!
	applyRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/import", adminCk, payload)
	if applyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 applying import, got %d: %s", applyRec.Code, applyRec.Body.String())
	}
	targetsAfterApply, _ := srv.PAM.ListTargets(ctx)
	if len(targetsAfterApply) != 2 {
		t.Fatalf("expected 2 targets after apply, got %d", len(targetsAfterApply))
	}

	// Verify export round-trip returns both targets cleanly and audit chain stays valid.
	expRec := doJSON(t, srv, http.MethodGet, "/api/v1/targets/export", adminCk, nil)
	var bundle pam.TargetExportBundle
	_ = json.Unmarshal(expRec.Body.Bytes(), &bundle)
	if bundle.SchemaVersion != 1 || len(bundle.Targets) != 2 {
		t.Fatalf("unexpected exported bundle: %+v", bundle)
	}

	ver, err := srv.Audit.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after target import: %v %+v", err, ver)
	}
	_ = auth.RoleAdmin
}
