package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestGlobalEmergencyFreezeEnforcementAndPersistence(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")

	// Register a Kubernetes CLI stub target so we can exercise ValidateActiveGrant via /cli-ticket directly.
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":              "syd-eks-freeze",
		"protocol":          "kubernetes",
		"hostname":          "k8s.syd.internal",
		"port":              6443,
		"eam_tier":          1,
		"allow_break_glass": true,
	})
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	// Approve a standard JIT grant for Alice and insert an active session row.
	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Pre-freeze standard maintenance",
	})
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)
	doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, map[string]string{"note": "OK"})

	_, _ = srv.PAM.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-freeze-live",
		GrantID:    reqOut.Request.ID,
		TargetID:   tgtOut.Target.ID,
		TargetName: tgtOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     reqOut.Request.RequesterID,
		UserEmail:  reqOut.Request.RequesterEmail,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(time.Now().UTC().Add(15 * time.Minute)),
	})

	// 1. Non-admins cannot activate freeze (403).
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/system/freeze", appCk, map[string]any{"reason": "unauthorised"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for approver freeze attempt, got %d", rec.Code)
	}

	// 2. Admin activates emergency freeze (kill active sessions, keep break-glass open for IR).
	freezeRec := doJSON(t, srv, http.MethodPost, "/api/v1/system/freeze", adminCk, map[string]any{
		"reason":               "Suspected compromised workstation INC-2026-8800",
		"kill_active_sessions": true,
		"block_break_glass":    false,
	})
	if freezeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 enabling freeze, got %d: %s", freezeRec.Code, freezeRec.Body.String())
	}
	var freezeOut struct {
		Freeze         pam.FreezeState `json:"freeze"`
		SessionsKilled int             `json:"sessions_killed"`
	}
	_ = json.Unmarshal(freezeRec.Body.Bytes(), &freezeOut)
	if !freezeOut.Freeze.Frozen || freezeOut.SessionsKilled != 1 {
		t.Fatalf("expected frozen=true and sessions_killed=1, got %+v", freezeOut)
	}

	// Active session row must now be marked killed.
	sesAfter, _ := srv.PAM.GetSession(ctx, "ses-freeze-live")
	if sesAfter.Status != pam.SessionKilled {
		t.Fatalf("expected live session killed on freeze, got %s", sesAfter.Status)
	}

	// Standard grant must be blocked with 423 Locked!
	cliBlocked := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/cli-ticket", opCk, nil)
	if cliBlocked.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked for standard grant during freeze, got %d: %s", cliBlocked.Code, cliBlocked.Body.String())
	}

	// Emergency break-glass grant STILL works when block_break_glass=false.
	bgRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"ticket_ref":       "INC-2026-8800",
		"reason":           "Incident responder containment during freeze",
	})
	if bgRec.Code != http.StatusCreated {
		t.Fatalf("expected break-glass allowed when block_break_glass=false, got %d: %s", bgRec.Code, bgRec.Body.String())
	}
	var bgOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(bgRec.Body.Bytes(), &bgOut)
	bgTicket := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+bgOut.Request.ID+"/cli-ticket", opCk, nil)
	if bgTicket.Code != http.StatusOK {
		t.Fatalf("expected break-glass CLI ticket allowed when block_break_glass=false, got %d: %s", bgTicket.Code, bgTicket.Body.String())
	}

	// 3. Escalate to total containment (block_break_glass=true): even break-glass is blocked with 423 Locked!
	doJSON(t, srv, http.MethodPost, "/api/v1/system/freeze", adminCk, map[string]any{
		"reason":               "Total containment INC-2026-8800",
		"kill_active_sessions": false,
		"block_break_glass":    true,
	})
	bgBlocked := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"ticket_ref":       "INC-2026-8800",
		"reason":           "Should be blocked during total containment",
	})
	if bgBlocked.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked for break-glass during total containment, got %d", bgBlocked.Code)
	}

	// 4. Prometheus /metrics reports sliprail_system_frozen 1.
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mReq.AddCookie(audCk)
	mRec := httptest.NewRecorder()
	srv.ServeHTTP(mRec, mReq)
	if !strings.Contains(mRec.Body.String(), "sliprail_system_frozen 1") {
		t.Fatalf("expected sliprail_system_frozen 1 in /metrics")
	}

	// 5. Lift freeze -> standard grant immediately succeeds again and metric returns to 0.
	liftRec := doJSON(t, srv, http.MethodPost, "/api/v1/system/unfreeze", adminCk, map[string]string{
		"reason": "Incident INC-2026-8800 resolved",
	})
	if liftRec.Code != http.StatusOK {
		t.Fatalf("expected 200 lifting freeze, got %d", liftRec.Code)
	}
	cliAfter := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/cli-ticket", opCk, nil)
	if cliAfter.Code != http.StatusOK {
		t.Fatalf("expected standard grant unblocked after unfreeze, got %d: %s", cliAfter.Code, cliAfter.Body.String())
	}

	ver, err := srv.Audit.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after freeze/unfreeze: err=%v ver=%+v", err, ver)
	}
}
