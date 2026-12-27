package api_test

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestRequestsAndSessionsCSVExportsAndFormulaNeutralisation(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// Operator cannot bulk-export requests or sessions CSV (403).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/requests/export", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator requests CSV export, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator sessions CSV export, got %d", rec.Code)
	}

	// Create a target and a request containing spreadsheet formula injection characters in reason & ticket_ref.
	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-csv-test-01",
		"protocol":             "ssh",
		"hostname":             "10.20.4.5",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             1,
		"max_duration_minutes": 30,
		"require_approval":     true,
		"approvals_required":   1,
	})
	var tOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tOut)

	rRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "=HYPERLINK(\"http://evil.invalid\",\"Click\")",
		"ticket_ref":       "+CHG-2026-999",
	})
	var rOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(rRec.Body.Bytes(), &rOut)

	_, _ = srv.PAM.CreateSession(t.Context(), pam.PAMSession{
		ID:                "sess-csv-1",
		GrantID:           rOut.Request.ID,
		TargetID:          tOut.Target.ID,
		TargetName:        tOut.Target.Name,
		Protocol:          pam.ProtocolSSH,
		UserID:            rOut.Request.RequesterID,
		UserEmail:         rOut.Request.RequesterEmail,
		Status:            pam.SessionKilled,
		StartedAt:         store.FormatTime(time.Now().UTC()),
		ExpiresAt:         store.FormatTime(time.Now().UTC().Add(15 * time.Minute)),
		TerminatedBy:      "bob.approver@acme.demo",
		TerminationReason: "@SUM(1+1)*cmd|' /C calc'!A0",
	})

	// Auditor downloads requests CSV and checks formula neutralisation.
	reqCSV := doJSON(t, srv, http.MethodGet, "/api/v1/requests/export", audCk, nil)
	if reqCSV.Code != http.StatusOK {
		t.Fatalf("requests CSV export failed: %d %s", reqCSV.Code, reqCSV.Body.String())
	}
	if !strings.Contains(reqCSV.Header().Get("Content-Type"), "text/csv") ||
		!strings.Contains(reqCSV.Header().Get("Content-Disposition"), "sliprail-access-requests.csv") ||
		reqCSV.Header().Get("Cache-Control") != "no-store" ||
		reqCSV.Header().Get("Pragma") != "no-cache" ||
		reqCSV.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected CSV headers: %+v", reqCSV.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(reqCSV.Body.String())).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("expected header + 1 request row, got len=%d err=%v", len(rows), err)
	}
	if rows[1][10] != "'+CHG-2026-999" {
		t.Fatalf("expected ticket_ref formula prefix neutralised, got %q", rows[1][10])
	}
	if rows[1][11] != `'=HYPERLINK("http://evil.invalid","Click")` {
		t.Fatalf("expected reason formula prefix neutralised, got %q", rows[1][11])
	}

	// Auditor downloads sessions CSV and checks formula neutralisation.
	sesCSV := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export", audCk, nil)
	if sesCSV.Code != http.StatusOK {
		t.Fatalf("sessions CSV export failed: %d %s", sesCSV.Code, sesCSV.Body.String())
	}
	if sesCSV.Header().Get("Cache-Control") != "no-store" || sesCSV.Header().Get("Pragma") != "no-cache" || sesCSV.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected strict no-store/nosniff headers on sessions CSV, got %+v", sesCSV.Header())
	}
	sesRows, err := csv.NewReader(strings.NewReader(sesCSV.Body.String())).ReadAll()
	if err != nil || len(sesRows) != 2 {
		t.Fatalf("expected header + 1 session row, got len=%d err=%v", len(sesRows), err)
	}
	if sesRows[1][16] != "'@SUM(1+1)*cmd|' /C calc'!A0" {
		t.Fatalf("expected termination_reason formula prefix neutralised, got %q", sesRows[1][16])
	}

	// Verify optional ?limit= parameter enforces exact N+1 truncation metadata and rejects invalid bounds (400).
	if badRec := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export?limit=0", audCk, nil); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for limit=0 on sessions export, got %d", badRec.Code)
	}
	if badRec := doJSON(t, srv, http.MethodGet, "/api/v1/requests/export?limit=abc", audCk, nil); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric limit on requests export, got %d", badRec.Code)
	}
	_, _ = srv.PAM.CreateSession(t.Context(), pam.PAMSession{
		ID:         "sess-csv-2",
		GrantID:    rOut.Request.ID,
		TargetID:   tOut.Target.ID,
		TargetName: tOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     rOut.Request.RequesterID,
		UserEmail:  rOut.Request.RequesterEmail,
		Status:     pam.SessionKilled,
		StartedAt:  store.FormatTime(time.Now().UTC().Add(-time.Minute)),
		ExpiresAt:  store.FormatTime(time.Now().UTC().Add(15 * time.Minute)),
	})
	limSesCSV := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export?limit=1", audCk, nil)
	if limSesCSV.Code != http.StatusOK || limSesCSV.Header().Get("X-Sliprail-Export-Count") != "1" || limSesCSV.Header().Get("X-Sliprail-Truncated") != "true" {
		t.Fatalf("expected limit=1 sessions export count=1 truncated=true, got code=%d count=%q truncated=%q",
			limSesCSV.Code, limSesCSV.Header().Get("X-Sliprail-Export-Count"), limSesCSV.Header().Get("X-Sliprail-Truncated"))
	}

	// Verify scoped automation tokens work: compliance:read -> requests/export, sessions:read -> sessions/export.
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Auditor CSV Collector",
		"scopes":          []string{"compliance:read", "sessions:read"},
		"expires_in_days": 30,
	})
	var tokOut struct {
		BearerToken string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)

	for _, path := range []string{"/api/v1/requests/export", "/api/v1/sessions/export"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tokOut.BearerToken)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for scoped token on %s, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Record normal + formula-prefixed flagged commands on sess-csv-1 and verify /commands/export.
	if err := srv.PAM.RecordCommand(t.Context(), "sess-csv-1", 1, 1.25, "uname -a", false, false, ""); err != nil {
		t.Fatalf("record normal command: %v", err)
	}
	if err := srv.PAM.RecordCommand(t.Context(), "sess-csv-1", 2, 4.5, "=cmd|' /C calc'!A0 && rm -rf /", false, true, "-HighRisk destructive rule"); err != nil {
		t.Fatalf("record flagged command: %v", err)
	}

	// Owner operator can export their own session commands CSV; another operator is forbidden (403).
	ownCmdCSV := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/sess-csv-1/commands/export", opCk, nil)
	if ownCmdCSV.Code != http.StatusOK {
		t.Fatalf("expected 200 for owner operator command CSV export, got %d: %s", ownCmdCSV.Code, ownCmdCSV.Body.String())
	}
	if !strings.Contains(ownCmdCSV.Header().Get("Content-Disposition"), "sliprail-session-sess-csv-1-commands.csv") ||
		ownCmdCSV.Header().Get("Cache-Control") != "no-store" ||
		ownCmdCSV.Header().Get("Pragma") != "no-cache" ||
		ownCmdCSV.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected command CSV headers: %+v", ownCmdCSV.Header())
	}
	cmdRows, err := csv.NewReader(strings.NewReader(ownCmdCSV.Body.String())).ReadAll()
	if err != nil || len(cmdRows) != 3 {
		t.Fatalf("expected header + 2 command rows, got len=%d err=%v", len(cmdRows), err)
	}
	if cmdRows[1][6] != "uname -a" {
		t.Fatalf("expected unescaped normal command, got %q", cmdRows[1][6])
	}
	if cmdRows[2][5] != "'-HighRisk destructive rule" {
		t.Fatalf("expected flag_reason leading '-' neutralised, got %q", cmdRows[2][5])
	}
	if cmdRows[2][6] != "'=cmd|' /C calc'!A0 && rm -rf /" {
		t.Fatalf("expected command leading '=' neutralised, got %q", cmdRows[2][6])
	}

	// ?flagged=1 returns only flagged rows and works with sessions:read scoped bearer token!
	flagReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/sess-csv-1/commands/export?flagged=1", nil)
	flagReq.Header.Set("Authorization", "Bearer "+tokOut.BearerToken)
	flagRec := httptest.NewRecorder()
	srv.ServeHTTP(flagRec, flagReq)
	if flagRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for sessions:read token on flagged commands CSV, got %d: %s", flagRec.Code, flagRec.Body.String())
	}
	flagRows, err := csv.NewReader(strings.NewReader(flagRec.Body.String())).ReadAll()
	if err != nil || len(flagRows) != 2 {
		t.Fatalf("expected header + 1 flagged command row, got len=%d err=%v", len(flagRows), err)
	}

	// Second operator cannot export Alice's session commands (403).
	otherOp, err := srv.Auth.CreateLocalUser(t.Context(), "eve.operator@acme.demo", "Eve Operator", "operator", "quokka-paperbark-teapot")
	if err != nil {
		t.Fatalf("create second operator: %v", err)
	}
	_, eveTok, _, err := srv.Auth.AuthenticateLocal(t.Context(), otherOp.Email, "quokka-paperbark-teapot", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login second operator: %v", err)
	}
	eveCk := &http.Cookie{Name: "sliprail_session", Value: eveTok}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/sess-csv-1/commands/export", eveCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for another operator exporting Alice's session commands, got %d", rec.Code)
	}

	// Audit list & export must accept YYYY-MM-DD bounds and reject malformed or inverted time windows cleanly (400).
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit?since=2026-01-01&until=2026-12-31&offset=-5", audCk, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid YYYY-MM-DD audit window, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit?since=not-a-date", audCk, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed audit since timestamp, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?format=csv&since=2026-12-31&until=2026-01-01", audCk, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for inverted audit export window, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?format=csv&since=2026-01-01", audCk, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("expected 200 CSV audit export with YYYY-MM-DD since, got %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Audit export must honour explicit ?limit=N and attach strict no-store/nosniff download headers.
	limRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?format=jsonl&limit=2", audCk, nil)
	if limRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for limited audit export, got %d: %s", limRec.Code, limRec.Body.String())
	}
	if limRec.Header().Get("Cache-Control") != "no-store" || limRec.Header().Get("Pragma") != "no-cache" || limRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing strict cache/nosniff headers on audit export: %+v", limRec.Header())
	}
	if limRec.Header().Get("X-Sliprail-Export-Count") != "2" || limRec.Header().Get("X-Sliprail-Truncated") != "true" {
		t.Fatalf("expected X-Sliprail-Export-Count=2 and X-Sliprail-Truncated=true when more events exist, got count=%q truncated=%q",
			limRec.Header().Get("X-Sliprail-Export-Count"), limRec.Header().Get("X-Sliprail-Truncated"))
	}
	lines := strings.Split(strings.TrimSpace(limRec.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 JSONL events when ?limit=2, got %d", len(lines))
	}

	// Exact boundary check: exporting with ?limit=exactTotal must report X-Sliprail-Truncated=false!
	allEvents, err := srv.Audit.Query(t.Context(), audit.QueryFilter{Limit: 5000}, true)
	if err != nil {
		t.Fatalf("query all audit events: %v", err)
	}
	exactReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/audit/export?format=jsonl&limit=%d", len(allEvents)), nil)
	exactReq.AddCookie(audCk)
	exactRec := httptest.NewRecorder()
	srv.ServeHTTP(exactRec, exactReq)
	if exactRec.Code != http.StatusOK || exactRec.Header().Get("X-Sliprail-Truncated") != "false" {
		t.Fatalf("expected X-Sliprail-Truncated=false at exact row boundary %d, got code=%d truncated=%q",
			len(allEvents), exactRec.Code, exactRec.Header().Get("X-Sliprail-Truncated"))
	}
}

func TestCSVExportsAndDashboardSummaryExceed200Rows(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	meRec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", opCk, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("get alice /auth/me failed: %d %s", meRec.Code, meRec.Body.String())
	}
	var meOut struct {
		User struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &meOut)
	alice := meOut.User
	otherOp, err := srv.Auth.CreateLocalUser(t.Context(), "frank.operator@acme.demo", "Frank Operator", "operator", "quokka-numbat-teapot")
	if err != nil {
		t.Fatalf("create second operator: %v", err)
	}

	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-scale-csv-01",
		"protocol":             "ssh",
		"hostname":             "10.20.4.99",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             1,
		"max_duration_minutes": 30,
	})
	if tRec.Code != http.StatusCreated {
		t.Fatalf("create target failed: %d %s", tRec.Code, tRec.Body.String())
	}
	var tResp struct {
		Target struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"target"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &tResp)

	// Seed 205 pending requests (202 for Alice + 3 for Frank) and 204 recorded sessions (201 for Alice + 3 for Frank).
	base := store.NowUTC().Add(-1 * time.Hour)
	futureExp := store.FormatTime(store.NowUTC().Add(4 * time.Hour))
	tx, err := st.DB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	for i := 1; i <= 205; i++ {
		uid, uemail := alice.ID, alice.Email
		if i > 202 {
			uid, uemail = otherOp.ID, otherOp.Email
		}
		ts := store.FormatTime(base.Add(time.Duration(i) * time.Second))
		reqID := fmt.Sprintf("req-bulk-%03d", i)
		if _, err := tx.ExecContext(t.Context(), `
			INSERT INTO access_requests (
				id, target_id, requester_id, requester_email, duration_minutes, reason, ticket_ref,
				status, approvals_required, approvals_count, is_break_glass,
				break_glass_reviewed_at, break_glass_reviewed_by, break_glass_review_note,
				reviewer_id, reviewer_email, review_note,
				created_at, starts_at, reviewed_at, approved_at, expires_at, revoked_at
			) VALUES (?, ?, ?, ?, 15, 'Scale test', 'CHG-200',
				'pending', 1, 0, 0,
				'', '', '',
				'', '', '',
				?, '', '', '', '', '')`,
			reqID, tResp.Target.ID, uid, uemail, ts,
		); err != nil {
			_ = tx.Rollback()
			t.Fatalf("insert request %d: %v", i, err)
		}
		if i <= 204 {
			sesUID, sesEmail := alice.ID, alice.Email
			if i > 201 {
				sesUID, sesEmail = otherOp.ID, otherOp.Email
			}
			sesID := fmt.Sprintf("ses-bulk-%03d", i)
			if _, err := tx.ExecContext(t.Context(), `
				INSERT INTO pam_sessions (
					id, grant_id, target_id, target_name, protocol, user_id, user_email,
					client_ip, status, host_key_fingerprint, recording_path, recording_sha256,
					recording_bytes, command_count, flagged_command_count, started_at, ended_at, expires_at,
					terminated_by, termination_reason
				) VALUES (?, ?, ?, ?, 'ssh', ?, ?,
					'10.0.0.8', 'ended', 'SHA256:bulk', '/tmp/bulk.cast', 'deadbeef',
					128, 0, 0, ?, ?, ?, '', '')`,
				sesID, reqID, tResp.Target.ID, tResp.Target.Name, sesUID, sesEmail, ts, ts, futureExp,
			); err != nil {
				_ = tx.Rollback()
				t.Fatalf("insert session %d: %v", i, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit tx: %v", err)
	}

	// CSV exports must include all 205 requests and 204 sessions (not truncated at 200!).
	reqCSV := doJSON(t, srv, http.MethodGet, "/api/v1/requests/export", audCk, nil)
	if reqCSV.Code != http.StatusOK {
		t.Fatalf("requests export failed: %d %s", reqCSV.Code, reqCSV.Body.String())
	}
	reqRows, err := csv.NewReader(strings.NewReader(reqCSV.Body.String())).ReadAll()
	if err != nil || len(reqRows) != 206 { // header + 205 rows
		t.Fatalf("expected 206 CSV rows (header + 205 requests), got len=%d err=%v", len(reqRows), err)
	}

	sesCSV := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export", audCk, nil)
	if sesCSV.Code != http.StatusOK {
		t.Fatalf("sessions export failed: %d %s", sesCSV.Code, sesCSV.Body.String())
	}
	sesRows, err := csv.NewReader(strings.NewReader(sesCSV.Body.String())).ReadAll()
	if err != nil || len(sesRows) != 205 { // header + 204 rows
		t.Fatalf("expected 205 CSV rows (header + 204 sessions), got len=%d err=%v", len(sesRows), err)
	}

	// Dashboard summary must report exact SQL counts > 200 for admin and RBAC-scoped counts for operator.
	adminDash := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/summary", adminCk, nil)
	if adminDash.Code != http.StatusOK {
		t.Fatalf("admin dashboard summary failed: %d %s", adminDash.Code, adminDash.Body.String())
	}
	var adminSummary struct {
		PendingRequests  int `json:"pending_requests"`
		TotalSessions    int `json:"total_sessions"`
		RecordedSessions int `json:"recorded_sessions"`
	}
	_ = json.Unmarshal(adminDash.Body.Bytes(), &adminSummary)
	if adminSummary.PendingRequests != 205 || adminSummary.TotalSessions != 204 || adminSummary.RecordedSessions != 204 {
		t.Fatalf("expected admin dashboard counts pending=205 total=204 recorded=204, got %+v", adminSummary)
	}

	opDash := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/summary", opCk, nil)
	if opDash.Code != http.StatusOK {
		t.Fatalf("operator dashboard summary failed: %d %s", opDash.Code, opDash.Body.String())
	}
	var opSummary struct {
		PendingRequests  int `json:"pending_requests"`
		TotalSessions    int `json:"total_sessions"`
		RecordedSessions int `json:"recorded_sessions"`
	}
	_ = json.Unmarshal(opDash.Body.Bytes(), &opSummary)
	if opSummary.PendingRequests != 202 || opSummary.TotalSessions != 201 || opSummary.RecordedSessions != 201 {
		t.Fatalf("expected operator RBAC dashboard counts pending=202 total=201 recorded=201, got %+v", opSummary)
	}
}
