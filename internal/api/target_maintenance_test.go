package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestTargetMaintenanceModePausesRequestsKillsSessionsAndResumes(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")

	// Create a target with tags.
	createRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-maint-test-01",
		"protocol":             "ssh",
		"hostname":             "10.20.5.5",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             1,
		"max_duration_minutes": 30,
		"require_approval":     false,
		"allow_break_glass":    true,
		"require_ticket":       false,
		"tags":                 []string{"sydney", "payments"},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create target status=%d: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	tid := created.Target.ID

	// Operator creates an auto-approved grant and we seed an active session against this target.
	grantRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tid,
		"duration_minutes": 15,
		"reason":           "Pre-maintenance work",
	})
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("create grant status=%d: %s", grantRec.Code, grantRec.Body.String())
	}
	var grantOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(grantRec.Body.Bytes(), &grantOut)

	_, err := srv.PAM.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-maint-live-1",
		GrantID:    grantOut.Request.ID,
		TargetID:   tid,
		TargetName: created.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     grantOut.Request.RequesterID,
		UserEmail:  grantOut.Request.RequesterEmail,
		Status:     pam.SessionActive,
		StartedAt:  store.FormatTime(store.NowUTC()),
	})
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}

	// 1. Non-admins (operator and approver) must be rejected with 403.
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/"+tid+"/maintenance", opCk, map[string]any{"enabled": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator maintenance toggle, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/"+tid+"/maintenance", appCk, map[string]any{"enabled": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for approver maintenance toggle, got %d", rec.Code)
	}

	// 2. Admin places target into maintenance mode and kills active sessions.
	pauseRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/"+tid+"/maintenance", adminCk, map[string]any{
		"enabled":              false,
		"kill_active_sessions": true,
		"reason":               "Quarterly OS patching window",
	})
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("pause target status=%d: %s", pauseRec.Code, pauseRec.Body.String())
	}
	var pauseOut struct {
		Target         pam.Target `json:"target"`
		SessionsKilled int        `json:"sessions_killed"`
	}
	_ = json.Unmarshal(pauseRec.Body.Bytes(), &pauseOut)
	if pauseOut.Target.Enabled || pauseOut.SessionsKilled != 1 {
		t.Fatalf("expected target disabled and 1 session killed, got %+v", pauseOut)
	}

	// Verify active session was marked killed.
	ses, err := srv.PAM.GetSession(ctx, "ses-maint-live-1")
	if err != nil || ses.Status != pam.SessionKilled {
		t.Fatalf("expected active session to be killed during maintenance, got status=%q err=%v", ses.Status, err)
	}

	// 3. New JIT requests and break-glass against paused target must be rejected!
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tid,
		"duration_minutes": 10,
		"reason":           "Should fail during maintenance",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request requesting paused target, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/break-glass", opCk, map[string]any{
		"target_id":        tid,
		"duration_minutes": 10,
		"reason":           "Break glass on disabled target",
		"ticket_ref":       "INC-900",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for break-glass on paused target, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Admin resumes target -> JIT requests succeed again!
	resumeRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets/"+tid+"/maintenance", adminCk, map[string]any{
		"enabled": true,
		"reason":  "Patching complete",
	})
	if resumeRec.Code != http.StatusOK {
		t.Fatalf("resume target status=%d: %s", resumeRec.Code, resumeRec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tid,
		"duration_minutes": 10,
		"reason":           "Post-maintenance verification",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 after resuming target, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Verify both maintenance audit events were recorded.
	for _, action := range []string{"target.maintenance_enabled", "target.maintenance_disabled"} {
		evts, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: action, Limit: 5}, false)
		if err != nil || len(evts) == 0 {
			t.Fatalf("expected audit event %q, got len=%d err=%v", action, len(evts), err)
		}
	}
}
