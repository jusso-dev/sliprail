package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestLoginRateLimitingAndInstantOffboarding(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	// Tighten rate limiter for fast deterministic testing (3 failures per minute).
	srv.Auth.SetRateLimiters(
		auth.NewLoginRateLimiter(3, time.Minute),
		auth.NewLoginRateLimiter(10, time.Minute),
	)

	// 1. Three bad passwords -> 401; 4th attempt -> 429 Too Many Requests with Retry-After!
	for i := 0; i < 3; i++ {
		rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
			"email":    "alice.operator@acme.demo",
			"password": "wrong-password",
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	rateLimitedRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "alice.operator@acme.demo",
		"password": auth.DemoPassword,
	})
	if rateLimitedRec.Code != http.StatusTooManyRequests || rateLimitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After header, got %d (Retry-After=%q)", rateLimitedRec.Code, rateLimitedRec.Header().Get("Retry-After"))
	}

	rlEvents, _ := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "auth.rate_limited", Limit: 5}, false)
	if len(rlEvents) != 1 {
		t.Fatalf("expected 1 auth.rate_limited audit event, got %d", len(rlEvents))
	}

	// 2. Admin creates a new local operator, approves a JIT grant, simulates an active session, then disables the user.
	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")

	newUserRec := doJSON(t, srv, http.MethodPost, "/api/v1/users", adminCk, map[string]string{
		"email":        "contractor@acme.demo",
		"display_name": "Temporary Contractor",
		"role":         "operator",
		"password":     "quokka-ironbark-teapot",
	})
	if newUserRec.Code != http.StatusCreated {
		t.Fatalf("create user failed (%d): %s", newUserRec.Code, newUserRec.Body.String())
	}
	var newUserOut struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(newUserRec.Body.Bytes(), &newUserOut)

	// Contractor signs in.
	loginRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "contractor@acme.demo",
		"password": "quokka-ironbark-teapot",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("contractor login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	var contractorCk *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			contractorCk = c
		}
	}

	// Create target + approved grant + active session for contractor.
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":     "syd-contractor-host",
		"protocol": "ssh",
		"hostname": "10.10.0.5",
		"eam_tier": 1,
	})
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", contractorCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 30,
		"reason":           "Contracted database migration",
	})
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)
	doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, nil)

	_, err := srv.PAM.CreateSession(context.Background(), pam.PAMSession{
		ID:         "ses-contractor-live",
		GrantID:    reqOut.Request.ID,
		TargetID:   tgtOut.Target.ID,
		TargetName: tgtOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     newUserOut.User.ID,
		UserEmail:  newUserOut.User.Email,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(time.Now().UTC().Add(30 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}

	// Admin cannot disable self (400).
	meRec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", adminCk, nil)
	var meOut struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &meOut)
	if r := doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+meOut.User.ID, adminCk, map[string]any{"enabled": false}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when admin tries to disable self, got %d", r.Code)
	}

	// Admin disables contractor -> browser session revoked, active grant revoked, active PAM session killed!
	disRec := doJSON(t, srv, http.MethodPatch, "/api/v1/users/"+newUserOut.User.ID, adminCk, map[string]any{
		"enabled": false,
	})
	if disRec.Code != http.StatusOK {
		t.Fatalf("disable contractor failed (%d): %s", disRec.Code, disRec.Body.String())
	}

	// Contractor's old browser cookie is immediately rejected (401).
	if r := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", contractorCk, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected disabled user's cookie to return 401, got %d", r.Code)
	}
	// Contractor's approved grant was immediately revoked.
	grantAfter, _ := srv.PAM.GetRequest(context.Background(), reqOut.Request.ID)
	if grantAfter.Status != pam.RequestRevoked {
		t.Fatalf("expected disabled user's grant to be revoked, got %s", grantAfter.Status)
	}
	// Contractor's active PAM session was immediately killed.
	sesAfter, _ := srv.PAM.GetSession(context.Background(), "ses-contractor-live")
	if sesAfter.Status != pam.SessionKilled {
		t.Fatalf("expected disabled user's active session to be killed, got %s", sesAfter.Status)
	}

	ver, err := srv.Audit.VerifyChain(context.Background())
	if err != nil || !ver.Valid {
		t.Fatalf("expected intact audit hash chain, got %+v", ver)
	}
}
