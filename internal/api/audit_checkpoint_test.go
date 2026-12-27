package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

func TestAuditCheckpointEndpointAndScopedToken(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. Operator must be denied (403).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/checkpoint", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator requesting checkpoint, got %d", rec.Code)
	}

	// 2. Auditor fetches a downloadable checkpoint receipt.
	cpRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/checkpoint?download=1", audCk, nil)
	if cpRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor checkpoint, got %d: %s", cpRec.Code, cpRec.Body.String())
	}
	if disp := cpRec.Header().Get("Content-Disposition"); !strings.Contains(disp, "sliprail-audit-checkpoint-seq") {
		t.Fatalf("expected attachment Content-Disposition header, got %q", disp)
	}
	var cp audit.Checkpoint
	if err := json.Unmarshal(cpRec.Body.Bytes(), &cp); err != nil {
		t.Fatalf("decode checkpoint: %v", err)
	}
	if cp.LastSeq < 1 || cp.HeadHash == "" || cp.CheckpointSHA256 == "" {
		t.Fatalf("incomplete checkpoint returned: %+v", cp)
	}
	if err := audit.VerifyCheckpointReceipt(cp, nil); err != nil {
		t.Fatalf("checkpoint receipt self-verification failed: %v", err)
	}

	// 3. Export JSONL audit ledger and cross-verify against the anchored checkpoint.
	exportRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?format=json", audCk, nil)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("audit export failed: %d", exportRec.Code)
	}
	vRes, err := audit.VerifyCheckpointAgainstJSONL(cp, bytes.NewReader(exportRec.Body.Bytes()), nil)
	if err != nil {
		t.Fatalf("verify checkpoint against JSONL error: %v", err)
	}
	if !vRes.Valid || !vRes.AnchorMatched || !vRes.LedgerChainValid {
		t.Fatalf("expected valid checkpoint verification against exported JSONL, got %+v", vRes)
	}

	// 4. A scoped audit:read automation token can mint WORM checkpoints cleanly, while compliance:read alone cannot.
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "WORM Anchor Archiver",
		"scopes":          []string{"audit:read"},
		"expires_in_days": 30,
	})
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("create audit:read token failed: %d: %s", tokRec.Code, tokRec.Body.String())
	}
	var created struct {
		Plaintext string `json:"bearer_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &created); err != nil || created.Plaintext == "" {
		t.Fatalf("missing token plaintext: %s", tokRec.Body.String())
	}

	bRec := doBearer(t, srv, http.MethodGet, "/api/v1/audit/checkpoint", created.Plaintext, nil)
	if bRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for audit:read bearer token on checkpoint, got %d: %s", bRec.Code, bRec.Body.String())
	}

	compTokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Compliance Only",
		"scopes":          []string{"compliance:read"},
		"expires_in_days": 30,
	})
	var compCreated struct {
		Plaintext string `json:"bearer_token"`
	}
	_ = json.Unmarshal(compTokRec.Body.Bytes(), &compCreated)
	deniedRec := doBearer(t, srv, http.MethodGet, "/api/v1/audit/checkpoint", compCreated.Plaintext, nil)
	if deniedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for compliance:read token on audit checkpoint, got %d", deniedRec.Code)
	}
}
