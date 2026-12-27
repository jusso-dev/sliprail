package sshproxy_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestSearchAsciicastTranscriptANSIAndMarkers(t *testing.T) {
	cast := strings.Join([]string{
		`{"version":2,"width":120,"height":36,"timestamp":1766610000,"title":"syd-db-01"}`,
		`[0.50,"o","opsadmin@syd-db-01:~$ cat /var/log/app.log\r\n"]`,
		`[1.25,"o","\u001b[31mERROR 1045\u001b[0m: access "]`,
		`[1.40,"o","denied for \u001b[1mcustomer-export.csv\u001b[0m\r\n"]`,
		`[3.10,"m","POLICY KILL: sensitive export detected"]`,
		`[4.00,"o","connection closed\r\n"]`,
	}, "\n")

	hits, total, err := sshproxy.SearchAsciicastTranscript(strings.NewReader(cast), "ERROR 1045", 5)
	if err != nil {
		t.Fatalf("search transcript: %v", err)
	}
	if total != 1 || len(hits) != 1 {
		t.Fatalf("expected 1 match, got total=%d len=%d (%+v)", total, len(hits), hits)
	}
	if hits[0].ElapsedSeconds != 1.25 {
		t.Fatalf("expected elapsed 1.25, got %v", hits[0].ElapsedSeconds)
	}
	if !strings.Contains(hits[0].Snippet, "ERROR 1045: access denied for customer-export.csv") {
		t.Fatalf("expected ANSI-stripped combined line, got %q", hits[0].Snippet)
	}

	// Marker search should also match and flag IsMarker=true.
	mHits, mTotal, err := sshproxy.SearchAsciicastTranscript(strings.NewReader(cast), "policy kill", 5)
	if err != nil || mTotal != 1 || len(mHits) != 1 || !mHits[0].IsMarker {
		t.Fatalf("expected marker match, got total=%d hits=%+v err=%v", mTotal, mHits, err)
	}

	// Pathological long line with Unicode case-folding expansion (Turkish dotted capital İ -> i + combining dot)
	// and newline-free >64 KiB stream must not panic and must still find the needle cleanly.
	longUnicode := strings.Repeat("İ", 300) + " TARGET-NEEDLE-AU " + strings.Repeat("x", 300)
	longChunk := strings.Repeat("A", 70*1024) + "LONG-NO-NEWLINE-HIT"
	edgeCast := strings.Join([]string{
		`{"version":2,"width":120,"height":36,"timestamp":1766610000,"title":"edge"}`,
		`[0.20,"o",` + `"` + longUnicode + `\n"]`,
		`[0.50,"o",` + `"` + longChunk + `"]`,
	}, "\n")
	uHits, uTotal, err := sshproxy.SearchAsciicastTranscript(strings.NewReader(edgeCast), "target-needle-au", 5)
	if err != nil || uTotal != 1 || len(uHits) != 1 || !strings.Contains(uHits[0].Snippet, "TARGET-NEEDLE-AU") {
		t.Fatalf("expected Unicode case-fold snippet match, got total=%d hits=%+v err=%v", uTotal, uHits, err)
	}
	lHits, lTotal, err := sshproxy.SearchAsciicastTranscript(strings.NewReader(edgeCast), "long-no-newline-hit", 5)
	if err != nil || lTotal != 1 || len(lHits) != 1 {
		t.Fatalf("expected bounded newline-free stream match, got total=%d hits=%+v err=%v", lTotal, lHits, err)
	}
}

func TestSearchTranscriptsEndpointRBACAndScopedToken(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	recDir := filepath.Join(tmpDir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	st, err := store.Open(filepath.Join(tmpDir, "search.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1",
		OrgName:           "Acme IT AU",
		DataResidency:     "Australia (Sydney)",
		DBPath:            filepath.Join(tmpDir, "search.db"),
		RecordingsDir:     recDir,
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		MaxRecordingBytes: 1024 * 1024,
		VaultKey:          key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	cipher, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes)

	opUser, opTok, _, err := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("op login: %v", err)
	}
	audUser, audTok, _, err := authSvc.AuthenticateDemoPersona(ctx, "dave.auditor@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("aud login: %v", err)
	}
	adminUser, _, _, err := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}

	reqApproval := false
	reqTicket := false
	target, err := pamSvc.CreateTarget(ctx, adminUser, "127.0.0.1", pam.TargetInput{
		Name:               "syd-forensics-01",
		Protocol:           pam.ProtocolSSH,
		Environment:        pam.EnvProduction,
		Hostname:           "10.0.0.10",
		Port:               22,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		RequireTicket:      &reqTicket,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	grant, err := pamSvc.CreateRequest(ctx, opUser, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 15,
		Reason:          "Transcript search fixture",
	})
	if err != nil {
		t.Fatalf("create grant: %v", err)
	}

	castPath := filepath.Join(recDir, "ses-forensic-1.cast")
	castData := strings.Join([]string{
		`{"version":2,"width":100,"height":30,"timestamp":1766610000,"title":"syd-forensics-01"}`,
		`[2.75,"o","\u001b[33mWARN\u001b[0m: database replica 10.42.8.19 lagged by 4800ms\r\n"]`,
	}, "\n") + "\n"
	if err := os.WriteFile(castPath, []byte(castData), 0o600); err != nil {
		t.Fatalf("write cast: %v", err)
	}
	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:            "ses-forensic-1",
		GrantID:       grant.ID,
		TargetID:      target.ID,
		TargetName:    target.Name,
		Protocol:      pam.ProtocolSSH,
		UserID:        opUser.ID,
		UserEmail:     opUser.Email,
		Status:        pam.SessionEnded,
		RecordingPath: castPath,
		StartedAt:     store.FormatTime(store.NowUTC()),
		EndedAt:       store.FormatTime(store.NowUTC()),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// 1. Operator must be denied (403).
	opReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/search-transcripts?q=10.42.8.19", nil)
	opReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: opTok})
	opRec := httptest.NewRecorder()
	srv.ServeHTTP(opRec, opReq)
	if opRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator transcript search, got %d", opRec.Code)
	}

	// 2. Query shorter than 2 chars, >200 chars, or >128-char user filter returns 400.
	for _, qs := range []string{
		"q=a",
		"q=" + strings.Repeat("x", 201),
		"q=lagged&user=" + strings.Repeat("u", 129),
	} {
		badReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/search-transcripts?"+qs, nil)
		badReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: audTok})
		badRec := httptest.NewRecorder()
		srv.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid query %q, got %d", qs, badRec.Code)
		}
	}

	// 3. Auditor finds the ANSI-stripped match cleanly and generates an audit event.
	audReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/search-transcripts?q=10.42.8.19", nil)
	audReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: audTok})
	audRec := httptest.NewRecorder()
	srv.ServeHTTP(audRec, audReq)
	if audRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for auditor transcript search, got %d: %s", audRec.Code, audRec.Body.String())
	}
	var payload struct {
		SessionsScanned int                               `json:"sessions_scanned"`
		SessionsMatched int                               `json:"sessions_matched"`
		Results         []sshproxy.TranscriptSearchResult `json:"results"`
	}
	if err := json.Unmarshal(audRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode search response: %v", err)
	}
	if payload.SessionsScanned != 1 || payload.SessionsMatched != 1 || len(payload.Results) != 1 {
		t.Fatalf("unexpected search payload: %+v", payload)
	}
	if payload.Results[0].SessionID != "ses-forensic-1" || payload.Results[0].ElapsedSeconds != 2.75 {
		t.Fatalf("unexpected hit: %+v", payload.Results[0])
	}
	if !strings.Contains(payload.Results[0].Snippet, "WARN: database replica 10.42.8.19 lagged by 4800ms") {
		t.Fatalf("unexpected snippet: %q", payload.Results[0].Snippet)
	}

	evts, err := auditLog.Query(ctx, audit.QueryFilter{Action: "sessions.transcript_search", Limit: 5}, false)
	if err != nil || len(evts) == 0 {
		t.Fatalf("expected sessions.transcript_search audit event, got len=%d err=%v", len(evts), err)
	}

	t.Run("nothing old is left out", func(t *testing.T) {
		searchOldRecords(t, srv, pamSvc, st, audTok, pam.PAMSession{
			GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
			UserID: opUser.ID, UserEmail: opUser.Email, Status: pam.SessionEnded,
		}, recDir)
	})

	// 4. Scoped sessions:read API token also works cleanly!
	_, bearer, err := authSvc.CreateAPIToken(ctx, audUser, "127.0.0.1", "SOC Transcript Bot", []string{auth.ScopeSessionsRead}, 30)
	if err != nil {
		t.Fatalf("create scoped token: %v", err)
	}
	tokReq := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/search-transcripts?q=lagged", nil)
	tokReq.Header.Set("Authorization", "Bearer "+bearer)
	tokRec := httptest.NewRecorder()
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK || !strings.Contains(tokRec.Body.String(), "ses-forensic-1") {
		t.Fatalf("expected 200 for sessions:read bearer token, got %d: %s", tokRec.Code, tokRec.Body.String())
	}
}

// searchOldRecords checks that lists and searches reach the oldest of many sessions, and that they say so when they
// stop before the end. A list that is cut off silently would tell an auditor that something never happened.
func searchOldRecords(t *testing.T, srv http.Handler, pamSvc *pam.Service, st *store.Store, token string, like pam.PAMSession, recDir string) {
	const count = 450
	now := store.NowUTC()
	for i := 1; i <= count; i++ {
		ses := like
		ses.ID = fmt.Sprintf("old-%04d", i)
		ses.StartedAt = store.FormatTime(now.Add(-time.Duration(i) * time.Hour))
		ses.EndedAt = ses.StartedAt
		text := "nothing here"
		switch i {
		case count:
			text = "the oldest needle"
		case 300:
			text = strings.Repeat("a long line of ordinary output\\r\\n", 300_000) + "at the very end, a needle" // over 8 MB
		}
		ses.RecordingPath = filepath.Join(recDir, ses.ID+".cast")
		cast := `{"version":2,"width":80,"height":24}` + "\n"
		for rest := text; rest != ""; {
			n := min(len(rest), 32*1024*33)
			cast += `[1.5,"o","` + rest[:n] + `"]` + "\n"
			rest = rest[n:]
		}
		if err := os.WriteFile(ses.RecordingPath, []byte(cast), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := pamSvc.CreateSession(context.Background(), ses); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB().Exec(`UPDATE pam_sessions SET termination_reason = 'Copied 100% of the _ledger_', flagged_command_count = 2 WHERE id = ?`, fmt.Sprintf("old-%04d", count)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE pam_sessions SET status = 'active', expires_at = ? WHERE id = 'old-0440'`, store.FormatTime(now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	get := func(path string, into any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	type list struct {
		Sessions []pam.PAMSession `json:"sessions"`
		More     bool             `json:"more"`
	}
	for path, want := range map[string]struct {
		rows  int
		more  bool
		first string
	}{
		"/api/v1/sessions":                       {200, true, "old-0440"}, // the open one comes first, although it is old
		"/api/v1/sessions?limit=1000":            {count + 1, false, "old-0440"},
		"/api/v1/sessions?limit=1&protocol=ssh":  {1, true, "old-0440"},
		"/api/v1/sessions?q=_LEDGER_":            {1, false, "old-0450"},
		"/api/v1/sessions?q=100%25+of":           {1, false, "old-0450"},
		"/api/v1/sessions?q=1%25of":              {0, false, ""}, // "%" is only a percent sign
		"/api/v1/sessions?alerts=1":              {1, false, "old-0450"},
		"/api/v1/sessions?protocol=rdp":          {0, false, ""},
		"/api/v1/sessions?status=active&limit=0": {1, false, "old-0440"},
		"/api/v1/sessions?q=old-0123":            {1, false, "old-0123"},
		"/api/v1/sessions?q=0123":                {0, false, ""}, // too short to be an ID
	} {
		var got list
		get(path, &got)
		if len(got.Sessions) != want.rows || got.More != want.more || want.rows > 0 && got.Sessions[0].ID != want.first {
			t.Errorf("%s: %d rows, more %v, first %+v; want %+v", path, len(got.Sessions), got.More, got.Sessions[:min(1, len(got.Sessions))], want)
		}
	}

	var found []string
	next, pages := "", 0
	for {
		var page struct {
			Results    []sshproxy.TranscriptSearchResult `json:"results"`
			Scanned    int                               `json:"sessions_scanned"`
			SearchedTo string                            `json:"searched_to"`
			Next       string                            `json:"next"`
			Unreadable []string                          `json:"unreadable"`
		}
		get("/api/v1/sessions/search-transcripts?q=needle&before="+next, &page)
		pages++
		if len(page.Unreadable) > 0 || page.SearchedTo == "" {
			t.Fatalf("page %d: %+v", pages, page)
		}
		for _, r := range page.Results {
			found = append(found, r.SessionID)
		}
		if next = page.Next; next == "" {
			break
		}
	}
	if strings.Join(found, " ") != "old-0300 old-0450" || pages != 3 {
		t.Fatalf("found %v in %d pages", found, pages)
	}
}
