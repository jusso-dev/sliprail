package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestConcurrentAuditWritesMaintainStrictHashChain(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	const workers = 20
	const perWorker = 5
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_, err := srv.Audit.Record(context.Background(), audit.Entry{
					Action:     "stress.event",
					Outcome:    "success",
					ActorEmail: fmt.Sprintf("worker-%d@acme.demo", workerID),
					Details:    map[string]any{"worker": workerID, "iter": i},
				})
				if err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent audit write failed: %v", err)
	}

	res, err := srv.Audit.VerifyChain(context.Background())
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected valid chain after concurrent writes, got %+v", res)
	}
	if res.TotalEvents < workers*perWorker {
		t.Fatalf("expected at least %d audit events, got %d", workers*perWorker, res.TotalEvents)
	}
}

func TestConcurrentApprovalRaces(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// 1. Single-approver race: Bob and Carol approve simultaneously -> exactly one 200 and one 409.
	t1Rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":               "syd-race-single",
		"protocol":           "ssh",
		"hostname":           "10.0.1.10",
		"eam_tier":           1,
		"approvals_required": 1,
	})
	var t1 struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(t1Rec.Body.Bytes(), &t1)

	r1Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        t1.Target.ID,
		"duration_minutes": 15,
		"reason":           "Concurrent single approval race test",
	})
	var r1 struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(r1Rec.Body.Bytes(), &r1)

	var okCount, conflictCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, ck := range []*http.Cookie{appCk, adminCk} {
		wg.Add(1)
		go func(cookie *http.Cookie) {
			defer wg.Done()
			<-start
			rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+r1.Request.ID+"/approve", cookie, map[string]string{"note": "race"})
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("unexpected status during single-approver race: %d %s", rec.Code, rec.Body.String())
			}
		}(ck)
	}
	close(start)
	wg.Wait()
	if okCount.Load() != 1 || conflictCount.Load() != 1 {
		t.Fatalf("expected 1 approval and 1 conflict, got ok=%d conflict=%d", okCount.Load(), conflictCount.Load())
	}

	// 2. Four-eyes duplicate approver race: same reviewer (Bob) sends two concurrent approvals -> 1 OK, 1 Conflict, status stays pending (1/2).
	t2Rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":               "syd-race-foureyes",
		"protocol":           "ssh",
		"hostname":           "10.0.1.11",
		"eam_tier":           0,
		"approvals_required": 2,
	})
	var t2 struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(t2Rec.Body.Bytes(), &t2)

	r2Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        t2.Target.ID,
		"duration_minutes": 15,
		"reason":           "Concurrent four-eyes duplicate reviewer race test",
		"ticket_ref":       "CHG-2026-RACE",
	})
	var r2 struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(r2Rec.Body.Bytes(), &r2)

	okCount.Store(0)
	conflictCount.Store(0)
	start2 := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start2
			rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+r2.Request.ID+"/approve", appCk, map[string]string{"note": "dup"})
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("unexpected status during four-eyes duplicate race: %d %s", rec.Code, rec.Body.String())
			}
		}()
	}
	close(start2)
	wg.Wait()
	if okCount.Load() != 1 || conflictCount.Load() != 1 {
		t.Fatalf("expected 1 OK and 1 conflict on duplicate reviewer race, got ok=%d conflict=%d", okCount.Load(), conflictCount.Load())
	}

	gotRec := doJSON(t, srv, http.MethodGet, "/api/v1/requests/"+r2.Request.ID, opCk, nil)
	var got struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(gotRec.Body.Bytes(), &got)
	if got.Request.Status != pam.RequestPending || got.Request.ApprovalsCount != 1 {
		t.Fatalf("expected pending 1/2 after duplicate reviewer race, got status=%s count=%d", got.Request.Status, got.Request.ApprovalsCount)
	}
}

func TestSecurityHardeningPayloadLimitsCSRFTraversalAndHeaders(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")

	// 1. Oversized JSON payload (>1 MiB) must be rejected cleanly with 400.
	oversized := `{"name":"big","protocol":"ssh","hostname":"10.0.0.1","description":"` + strings.Repeat("A", 1200*1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/targets", bytes.NewBufferString(oversized))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminCk)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >1MiB request body, got %d", rec.Code)
	}

	// 2. Cross-origin CSRF attempt on state-changing endpoint must be rejected with 403.
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/targets", bytes.NewBufferString(`{"name":"csrf","protocol":"ssh","hostname":"10.0.0.1"}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.Header.Set("Origin", "https://attacker.example.com")
	csrfReq.AddCookie(adminCk)
	csrfRec := httptest.NewRecorder()
	srv.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", csrfRec.Code)
	}

	// 3. Verify baseline security headers on /api/ responses.
	hdrRec := doJSON(t, srv, http.MethodGet, "/api/v1/targets", adminCk, nil)
	if hdrRec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		hdrRec.Header().Get("X-Frame-Options") != "DENY" ||
		hdrRec.Header().Get("Referrer-Policy") != "no-referrer" ||
		hdrRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing expected security headers: %+v", hdrRec.Header())
	}

	// 4. Path-traversal and SQL-injection probes in path parameters must fail safely with 404.
	probes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/targets/..%2F..%2Fetc%2Fpasswd"},
		{http.MethodGet, "/api/v1/targets/'%20OR%201=1--"},
		{http.MethodGet, "/api/v1/sessions/..%2Fvault.key"},
		{http.MethodDelete, "/api/v1/credentials/'%3B%20DROP%20TABLE%20credentials%3B--"},
	}
	for _, p := range probes {
		pRec := doJSON(t, srv, p.method, p.path, adminCk, nil)
		if pRec.Code != http.StatusNotFound && pRec.Code != http.StatusBadRequest {
			t.Fatalf("probe %s %s returned unexpected status %d: %s", p.method, p.path, pRec.Code, pRec.Body.String())
		}
	}

	// Ensure database tables and audit hash chain remain completely intact after probes.
	verifyRes, err := srv.Audit.VerifyChain(context.Background())
	if err != nil || !verifyRes.Valid {
		t.Fatalf("audit chain damaged after security probes: err=%v res=%+v", err, verifyRes)
	}
}
