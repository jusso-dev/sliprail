package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestFourEyesDualApprovalAndBreakGlassPostHocReview(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCookie := loginDemo(t, srv, "carol.admin@acme.demo")
	opCookie := loginDemo(t, srv, "alice.operator@acme.demo")
	appCookie := loginDemo(t, srv, "bob.approver@acme.demo")
	audCookie := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. Admin creates a Tier 0 target requiring 2 distinct approvers (four-eyes) with break-glass enabled.
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-tier0-pki-ca",
		"protocol":             "ssh",
		"hostname":             "pki-ca.syd.blaktail",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             0,
		"approvals_required":   2,
		"allow_break_glass":    true,
		"max_duration_minutes": 30,
	})
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create four-eyes target failed (%d): %s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)
	if tgtOut.Target.ApprovalsRequired != 2 || !tgtOut.Target.AllowBreakGlass {
		t.Fatalf("expected approvals_required=2 and allow_break_glass=true, got %+v", tgtOut.Target)
	}

	// 2. Alice requests standard JIT access.
	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 20,
		"reason":           "Rotate subordinate CA CRL distribution key",
		"ticket_ref":       "CHG-2026-8801",
	})
	if reqRec.Code != http.StatusCreated {
		t.Fatalf("create request failed (%d): %s", reqRec.Code, reqRec.Body.String())
	}
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)

	// 3. First approval by Bob -> still pending (1/2)!
	app1Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]any{
		"note": "First approver sign-off",
	})
	if app1Rec.Code != http.StatusOK {
		t.Fatalf("first approval failed (%d): %s", app1Rec.Code, app1Rec.Body.String())
	}
	_ = json.Unmarshal(app1Rec.Body.Bytes(), &reqOut)
	if reqOut.Request.Status != pam.RequestPending || reqOut.Request.ApprovalsCount != 1 {
		t.Fatalf("expected pending with 1/2 approvals, got status=%s count=%d", reqOut.Request.Status, reqOut.Request.ApprovalsCount)
	}

	// 4. Bob tries to approve a second time -> 409 Conflict!
	dupRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]any{
		"note": "Duplicate approval attempt",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate approval by same reviewer, got %d: %s", dupRec.Code, dupRec.Body.String())
	}

	// 5. Second distinct approval by Carol (Admin) -> transitions to approved (2/2) with expiry!
	app2Rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", adminCookie, map[string]any{
		"note": "Second approver sign-off",
	})
	if app2Rec.Code != http.StatusOK {
		t.Fatalf("second approval failed (%d): %s", app2Rec.Code, app2Rec.Body.String())
	}
	_ = json.Unmarshal(app2Rec.Body.Bytes(), &reqOut)
	if reqOut.Request.Status != pam.RequestApproved || reqOut.Request.ApprovalsCount != 2 || len(reqOut.Request.Approvals) != 2 || reqOut.Request.ExpiresAt == "" {
		t.Fatalf("expected approved with 2 distinct approvals and expiry, got %+v", reqOut.Request)
	}

	// 6. Emergency Break-Glass: missing incident ref or short reason must fail.
	badBG := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 30,
		"reason":           "short",
	})
	if badBG.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid break-glass payload, got %d", badBG.Code)
	}

	// 7. Valid break-glass invocation caps duration to 15 min, activates immediately, logs CRITICAL event.
	bgRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 60, // Requested 60 min; must be capped strictly to 15 min!
		"reason":           "P1 outage: primary Sydney OCSP responder down impacting authentication",
		"ticket_ref":       "INC-2026-9911",
	})
	if bgRec.Code != http.StatusCreated {
		t.Fatalf("break-glass invocation failed (%d): %s", bgRec.Code, bgRec.Body.String())
	}
	var bgOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(bgRec.Body.Bytes(), &bgOut)
	if !bgOut.Request.IsBreakGlass || bgOut.Request.Status != pam.RequestApproved || bgOut.Request.DurationMinutes != 15 {
		t.Fatalf("expected immediate 15-min break-glass approval, got %+v", bgOut.Request)
	}

	// 8. Operator cannot self-review their own break-glass (403).
	selfRev := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+bgOut.Request.ID+"/review-break-glass", opCookie, map[string]any{
		"note": "Reviewing myself",
	})
	if selfRev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator self-reviewing break-glass, got %d", selfRev.Code)
	}

	// 9. Auditor completes independent post-hoc review.
	audRev := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+bgOut.Request.ID+"/review-break-glass", audCookie, map[string]any{
		"note": "Confirmed P1 incident INC-2026-9911 and audited all executed commands.",
	})
	if audRev.Code != http.StatusOK {
		t.Fatalf("auditor break-glass review failed (%d): %s", audRev.Code, audRev.Body.String())
	}
	_ = json.Unmarshal(audRev.Body.Bytes(), &bgOut)
	if bgOut.Request.BreakGlassReviewedBy != "dave.auditor@acme.demo" || bgOut.Request.BreakGlassReviewedAt == "" {
		t.Fatalf("expected post-hoc review metadata persisted, got %+v", bgOut.Request)
	}

	// 10. Verify critical break-glass audit event exists and full hash chain is intact.
	bgEvents, err := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "access.break_glass_invoked", Limit: 5}, false)
	if err != nil || len(bgEvents) != 1 || bgEvents[0].Severity != "critical" {
		t.Fatalf("expected 1 critical access.break_glass_invoked event, got %+v (err=%v)", bgEvents, err)
	}
	ver, err := srv.Audit.VerifyChain(context.Background())
	if err != nil || !ver.Valid {
		t.Fatalf("expected intact audit hash chain, got %+v", ver)
	}
}
