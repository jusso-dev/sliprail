package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestGlobalCommandSearchAndRBAC(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":     "syd-forensics-01",
		"protocol": "ssh",
		"hostname": "10.0.1.9",
		"eam_tier": 1,
	})
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Forensic command search test",
	})
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)
	doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, nil)

	_, err := srv.PAM.CreateSession(ctx, pam.PAMSession{
		ID:            "ses-search-1",
		GrantID:       reqOut.Request.ID,
		TargetID:      tgtOut.Target.ID,
		TargetName:    tgtOut.Target.Name,
		Protocol:      pam.ProtocolSSH,
		UserID:        reqOut.Request.RequesterID,
		UserEmail:     reqOut.Request.RequesterEmail,
		Status:        pam.SessionEnded,
		RecordingPath: "/tmp/fake.cast",
		ExpiresAt:     store.FormatTime(time.Now().UTC().Add(10 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	_ = srv.PAM.RecordCommand(ctx, "ses-search-1", 1, 1.5, "systemctl status nginx", false, false, "")
	_ = srv.PAM.RecordCommand(ctx, "ses-search-1", 2, 4.2, "iptables -F", false, true, "Firewall flush")

	// Operators cannot run global command search (403).
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/commands/search?q=iptables", opCk, nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator command search, got %d", r.Code)
	}

	// Auditor searches all commands matching 'nginx'.
	res1 := doJSON(t, srv, http.MethodGet, "/api/v1/commands/search?q=nginx", audCk, nil)
	if res1.Code != http.StatusOK {
		t.Fatalf("auditor search failed (%d): %s", res1.Code, res1.Body.String())
	}
	var out1 struct {
		Results []pam.CommandSearchResult `json:"results"`
	}
	_ = json.Unmarshal(res1.Body.Bytes(), &out1)
	if len(out1.Results) != 1 || out1.Results[0].Command != "systemctl status nginx" || !out1.Results[0].HasRecording {
		t.Fatalf("unexpected search results for nginx: %+v", out1.Results)
	}

	// Auditor filters flagged alerts only.
	res2 := doJSON(t, srv, http.MethodGet, "/api/v1/commands/search?flagged=true", audCk, nil)
	var out2 struct {
		Results []pam.CommandSearchResult `json:"results"`
	}
	_ = json.Unmarshal(res2.Body.Bytes(), &out2)
	if len(out2.Results) != 1 || out2.Results[0].Command != "iptables -F" || !out2.Results[0].Flagged {
		t.Fatalf("unexpected flagged search results: %+v", out2.Results)
	}

	// Oversized search and audit filter query parameters must return 400 Bad Request.
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/commands/search?q="+strings.Repeat("a", 201), audCk, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >200-char command search q, got %d", r.Code)
	}
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/commands/search?user="+strings.Repeat("u", 129), audCk, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >128-char command search user, got %d", r.Code)
	}
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/audit?q="+strings.Repeat("x", 201), audCk, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >200-char audit search q, got %d", r.Code)
	}
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?actor="+strings.Repeat("a", 255), audCk, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >254-char audit export actor filter, got %d", r.Code)
	}

	// Disabled demo account must return 403 Forbidden (not 401) on /api/v1/auth/demo.
	aliceID := reqOut.Request.RequesterID
	if r := doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+aliceID, adminCk, map[string]any{"enabled": false}); r.Code != http.StatusOK {
		t.Fatalf("disable alice failed: %d", r.Code)
	}
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/auth/demo", nil, map[string]string{"email": "alice.operator@acme.demo"}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for disabled demo persona, got %d (%s)", r.Code, r.Body.String())
	}
}
