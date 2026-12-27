package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
)

func TestSelfServicePasswordRotationAndOwnSessionManagement(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	// 1. Alice signs in from two independent sessions (browser 1 and browser 2).
	ck1 := loginDemo(t, srv, "alice.operator@acme.demo")
	ck2 := loginDemo(t, srv, "alice.operator@acme.demo")
	bobCk := loginDemo(t, srv, "bob.approver@acme.demo")

	// 2. Alice lists her own active sessions via ck1 -> expects 2 sessions, 1 marked current, no raw token leaked.
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/sessions", ck1, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list own sessions status=%d: %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), ck1.Value) || strings.Contains(listRec.Body.String(), ck2.Value) {
		t.Fatalf("SECURITY FAILURE: raw session token leaked in /api/v1/auth/sessions response")
	}
	var listResp struct {
		Sessions []auth.AuthSessionInfo `json:"sessions"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	if len(listResp.Sessions) != 2 {
		t.Fatalf("expected 2 sessions for Alice, got %d", len(listResp.Sessions))
	}
	var currentID, otherID string
	for _, s := range listResp.Sessions {
		if s.Current {
			currentID = s.ID
		} else {
			otherID = s.ID
		}
	}
	if currentID == "" || otherID == "" {
		t.Fatalf("expected one current and one other session, got %+v", listResp.Sessions)
	}

	// 3. Bob cannot revoke Alice's session (strict user isolation -> 404).
	if rec := doJSON(t, srv, http.MethodDelete, "/api/v1/auth/sessions/"+otherID, bobCk, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when Bob tries to revoke Alice's session, got %d", rec.Code)
	}

	// 4. Alice revokes her second session -> ck2 immediately becomes invalid (401), ck1 remains valid (200).
	if rec := doJSON(t, srv, http.MethodDelete, "/api/v1/auth/sessions/"+otherID, ck1, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking own session, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", ck2, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked session ck2 to fail with 401, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", ck1, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected current session ck1 to remain valid, got %d", rec.Code)
	}

	// 5. Open a third session ck3 to prove password rotation revokes all OTHER sessions while keeping ck1 alive.
	ck3 := loginDemo(t, srv, "alice.operator@acme.demo")

	// Wrong current password must fail with 401 and audit auth.password_change_failed.
	wrongRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/change-password", ck1, map[string]string{
		"current_password": "DefinitelyWrongPassword!",
		"new_password":     "NewStrongAU!2026Pass",
	})
	if wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong current password, got %d", wrongRec.Code)
	}

	// Short password must fail with 400.
	shortRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/change-password", ck1, map[string]string{
		"current_password": auth.DemoPassword,
		"new_password":     "short",
	})
	if shortRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for <10 char password, got %d", shortRec.Code)
	}

	// Valid password rotation keeps ck1 active and revokes ck3!
	const freshPassword = "RotatedSovereignAU!2026"
	okRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/change-password", ck1, map[string]string{
		"current_password": auth.DemoPassword,
		"new_password":     freshPassword,
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 rotating own password, got %d: %s", okRec.Code, okRec.Body.String())
	}
	var rotResp struct {
		Changed              bool  `json:"changed"`
		OtherSessionsRevoked int64 `json:"other_sessions_revoked"`
	}
	_ = json.Unmarshal(okRec.Body.Bytes(), &rotResp)
	if !rotResp.Changed || rotResp.OtherSessionsRevoked != 1 {
		t.Fatalf("unexpected rotation payload: %+v", rotResp)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", ck1, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected current session ck1 preserved after own password change, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", ck3, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected other session ck3 revoked after password change, got %d", rec.Code)
	}

	// Old password fails local login; new password succeeds local login!
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "alice.operator@acme.demo",
		"password": auth.DemoPassword,
	}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old password to be rejected after rotation, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "alice.operator@acme.demo",
		"password": freshPassword,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected new password to sign in cleanly, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify audit trail recorded password_change_failed, password_changed, and session_revoked.
	for _, action := range []string{"auth.session_revoked", "auth.password_change_failed", "auth.password_changed"} {
		evts, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: action, Limit: 5}, false)
		if err != nil || len(evts) == 0 {
			t.Fatalf("expected audit event %q, got len=%d err=%v", action, len(evts), err)
		}
	}
}
