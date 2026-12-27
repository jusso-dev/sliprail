package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestDashboardAnalyticsDigestScopingLatencyAndOverdueSLA(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	baseTime := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	now := baseTime
	srv.PAM.SetClock(func() time.Time { return now })

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// Seed a target requiring 1 approval and allowing break-glass.
	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-analytics-01",
		"protocol":             "ssh",
		"hostname":             "10.20.11.5",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             0,
		"max_duration_minutes": 30,
		"require_approval":     true,
		"approvals_required":   1,
		"allow_break_glass":    true,
		"require_ticket":       false,
	})
	if tRec.Code != http.StatusCreated {
		t.Fatalf("create target failed: %d %s", tRec.Code, tRec.Body.String())
	}
	var tOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tOut)

	// 1. Alice requests access at T+0, approved by Bob at T+120s (latency = 120s).
	r1Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Analytics test approved grant",
	})
	var r1Out struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(r1Rec.Body.Bytes(), &r1Out)

	now = baseTime.Add(2 * time.Minute)
	if appRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+r1Out.Request.ID+"/approve", appCk, map[string]string{
		"note": "Approved after 2 minutes",
	}); appRec.Code != http.StatusOK {
		t.Fatalf("approve r1 failed: %d %s", appRec.Code, appRec.Body.String())
	}

	// 2. Bob submits a separate pending request at T+2m, then clock advances 40m -> overdue SLA!
	r2Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", appCk, map[string]any{
		"target_id":        tOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Bob pending overdue SLA check",
	})
	if r2Rec.Code != http.StatusCreated {
		t.Fatalf("create r2 failed: %d %s", r2Rec.Code, r2Rec.Body.String())
	}

	// 3. Carol invokes break-glass at T+42m.
	now = baseTime.Add(42 * time.Minute)
	bgRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", adminCk, map[string]any{
		"target_id":        tOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Emergency incident mitigation",
		"ticket_ref":       "INC-2026-9001",
	})
	if bgRec.Code != http.StatusCreated {
		t.Fatalf("break-glass failed: %d %s", bgRec.Code, bgRec.Body.String())
	}

	// 4. Insert a session and flagged command on Alice's grant for today.
	_, err := srv.PAM.CreateSession(t.Context(), pam.PAMSession{
		ID:         "sess-analytics-1",
		GrantID:    r1Out.Request.ID,
		TargetID:   tOut.Target.ID,
		TargetName: tOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     r1Out.Request.RequesterID,
		UserEmail:  r1Out.Request.RequesterEmail,
		Status:     pam.SessionEnded,
		StartedAt:  store.FormatTime(now),
		ExpiresAt:  r1Out.Request.ExpiresAt,
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	_, _ = st.DB().Exec(`INSERT INTO session_commands (session_id, seq, elapsed_seconds, command, redacted, flagged, flag_reason, recorded_at) VALUES (?, 1, 1.5, 'cat /etc/shadow', 0, 1, 'Sensitive credential read', ?)`,
		"sess-analytics-1", store.FormatTime(now))

	// 5. Auditor sees full org-wide analytics (3 requests, 1 break-glass, 1 pending overdue, 120s latency, 1 session, 1 flagged command).
	audRec := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/analytics?days=7", audCk, nil)
	if audRec.Code != http.StatusOK {
		t.Fatalf("auditor analytics failed: %d %s", audRec.Code, audRec.Body.String())
	}
	var audOut struct {
		Analytics pam.AccessAnalytics `json:"analytics"`
	}
	_ = json.Unmarshal(audRec.Body.Bytes(), &audOut)
	a := audOut.Analytics
	if a.WindowDays != 7 || len(a.Daily) != 7 {
		t.Fatalf("expected 7 daily buckets, got window=%d len=%d", a.WindowDays, len(a.Daily))
	}
	if a.RequestsInWindow != 3 || a.BreakGlassCount != 1 || a.PendingOverdueCount != 1 {
		t.Fatalf("unexpected request analytics: %+v", a)
	}
	if a.SessionsInWindow != 1 || a.FlaggedCommandsInWindow != 1 {
		t.Fatalf("unexpected session/flagged analytics: %+v", a)
	}
	if a.ApprovalLatencyMedianSeconds != 120 || a.ApprovalLatencyMeanSeconds != 120 {
		t.Fatalf("expected 120s approval latency median/mean, got median=%.1f mean=%.1f", a.ApprovalLatencyMedianSeconds, a.ApprovalLatencyMeanSeconds)
	}
	if len(a.TopTargets) != 1 || a.TopTargets[0].TargetName != "syd-analytics-01" {
		t.Fatalf("unexpected top targets: %+v", a.TopTargets)
	}

	// 6. Operator least-privilege scoping: Alice only sees her own 1 request (NOT Bob's pending or Carol's break-glass).
	opRec := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/analytics?days=7", opCk, nil)
	if opRec.Code != http.StatusOK {
		t.Fatalf("operator analytics failed: %d %s", opRec.Code, opRec.Body.String())
	}
	var opOut struct {
		Analytics pam.AccessAnalytics `json:"analytics"`
	}
	_ = json.Unmarshal(opRec.Body.Bytes(), &opOut)
	if opOut.Analytics.RequestsInWindow != 1 || opOut.Analytics.BreakGlassCount != 0 || opOut.Analytics.PendingOverdueCount != 0 {
		t.Fatalf("operator analytics leaked peer requests: %+v", opOut.Analytics)
	}

	// 7. compliance:read automation token can scrape /api/v1/dashboard/analytics.
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Executive Digest Reader",
		"scopes":          []string{"compliance:read"},
		"expires_in_days": 30,
	})
	var tokOut struct {
		BearerToken string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)
	tReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/analytics?days=14", nil)
	tReq.Header.Set("Authorization", "Bearer "+tokOut.BearerToken)
	tRes := httptest.NewRecorder()
	srv.ServeHTTP(tRes, tReq)
	if tRes.Code != http.StatusOK {
		t.Fatalf("expected 200 for compliance:read token analytics, got %d: %s", tRes.Code, tRes.Body.String())
	}
}
