package api_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

func TestSignedAuditArchiveEndpointManifestAndScopedToken(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. Operator must be denied (403).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator requesting audit archive, got %d", rec.Code)
	}

	verifyZip := func(raw []byte) {
		t.Helper()
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Fatalf("open audit archive zip: %v", err)
		}
		files := make(map[string][]byte, len(zr.File))
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open entry %s: %v", f.Name, err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			files[f.Name] = b
		}
		for _, reqName := range []string{"audit-events.jsonl", "checkpoint.json", "VERIFY-README.txt", "MANIFEST.sha256"} {
			if _, ok := files[reqName]; !ok {
				t.Fatalf("missing required archive entry %q", reqName)
			}
		}

		// Verify every SHA-256 entry in MANIFEST.sha256 matches exact archive bytes.
		lines := strings.Split(strings.TrimSpace(string(files["MANIFEST.sha256"])), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 manifest entries, got %d: %s", len(lines), string(files["MANIFEST.sha256"]))
		}
		for _, line := range lines {
			parts := strings.SplitN(line, "  ", 2)
			if len(parts) != 2 {
				t.Fatalf("malformed manifest line: %q", line)
			}
			sum := sha256.Sum256(files[parts[1]])
			if hex.EncodeToString(sum[:]) != parts[0] {
				t.Fatalf("manifest SHA-256 mismatch for %s", parts[1])
			}
		}

		// Cryptographically cross-verify checkpoint.json against audit-events.jsonl!
		var cp audit.Checkpoint
		if err := json.Unmarshal(files["checkpoint.json"], &cp); err != nil {
			t.Fatalf("decode checkpoint.json: %v", err)
		}
		res, err := audit.VerifyCheckpointAgainstJSONL(cp, bytes.NewReader(files["audit-events.jsonl"]), nil)
		if err != nil || !res.Valid || !res.AnchorMatched || !res.LedgerChainValid {
			t.Fatalf("archive checkpoint cross-verification failed: %+v (err=%v)", res, err)
		}
	}

	// 2. Auditor downloads signed ZIP archive and validates every file + checkpoint anchor.
	rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive", audCk, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on audit archive, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/zip" || rec.Header().Get("X-Sliprail-Checkpoint-SHA256") == "" {
		t.Fatalf("unexpected archive headers: %+v", rec.Header())
	}
	verifyZip(rec.Body.Bytes())

	// 3. Scoped audit:read automation token can pull signed audit archives cleanly!
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Weekly WORM Archive Job",
		"scopes":          []string{"audit:read"},
		"expires_in_days": 30,
	})
	var created struct {
		Plaintext string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &created)

	bRec := doBearer(t, srv, http.MethodGet, "/api/v1/audit/archive", created.Plaintext, nil)
	if bRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for audit:read token on archive, got %d", bRec.Code)
	}
	verifyZip(bRec.Body.Bytes())

	// 4. Time-bounded signed audit archive embeds window-events.jsonl + window-summary.json
	// alongside the complete chain-verified audit-events.jsonl + checkpoint.json, and rejects bad bounds.
	if badRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive?since=not-a-date", audCk, nil); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed since bound, got %d", badRec.Code)
	}
	if invRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive?since=2026-12-31&until=2026-01-01", audCk, nil); invRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on inverted since/until window, got %d", invRec.Code)
	}

	winRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive?since=2020-01-01&until=2030-12-31", audCk, nil)
	if winRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on windowed audit archive, got %d: %s", winRec.Code, winRec.Body.String())
	}
	if winRec.Header().Get("X-Sliprail-Archive-Window-Events") == "" {
		t.Fatalf("expected X-Sliprail-Archive-Window-Events header on windowed archive")
	}
	zr, err := zip.NewReader(bytes.NewReader(winRec.Body.Bytes()), int64(winRec.Body.Len()))
	if err != nil {
		t.Fatalf("open windowed archive zip: %v", err)
	}
	winFiles := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		winFiles[f.Name] = b
	}
	for _, reqName := range []string{"audit-events.jsonl", "window-events.jsonl", "window-summary.json", "checkpoint.json", "VERIFY-README.txt", "MANIFEST.sha256"} {
		if _, ok := winFiles[reqName]; !ok {
			t.Fatalf("windowed archive missing %q", reqName)
		}
	}
	// Verify every manifest digest matches all 5 payload files.
	mLines := strings.Split(strings.TrimSpace(string(winFiles["MANIFEST.sha256"])), "\n")
	if len(mLines) != 5 {
		t.Fatalf("expected 5 manifest entries in windowed archive, got %d", len(mLines))
	}
	for _, line := range mLines {
		parts := strings.SplitN(line, "  ", 2)
		sum := sha256.Sum256(winFiles[parts[1]])
		if hex.EncodeToString(sum[:]) != parts[0] {
			t.Fatalf("windowed manifest SHA-256 mismatch for %s", parts[1])
		}
	}
	var summary audit.ArchiveWindowSummary
	if err := json.Unmarshal(winFiles["window-summary.json"], &summary); err != nil || summary.MatchedEvents < 1 {
		t.Fatalf("unexpected window-summary.json: %+v err=%v", summary, err)
	}
	var winCP audit.Checkpoint
	_ = json.Unmarshal(winFiles["checkpoint.json"], &winCP)
	winVer, winErr := audit.VerifyCheckpointAgainstJSONL(winCP, bytes.NewReader(winFiles["audit-events.jsonl"]), nil)
	if winErr != nil || !winVer.Valid || !winVer.AnchorMatched {
		t.Fatalf("windowed archive checkpoint verification failed: %+v err=%v", winVer, winErr)
	}
}
