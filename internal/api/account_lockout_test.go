package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
)

func TestPersistentAccountLockoutSurvivesRestartAndAdminUnlock(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	// Raise in-memory rate limiters so we specifically exercise SQLite persistent lockout
	// across simulated server restarts and distributed IPs.
	srv.Auth.SetRateLimiters(
		auth.NewLoginRateLimiter(50, time.Minute),
		auth.NewLoginRateLimiter(50, time.Minute),
	)

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// Create a dedicated local account to test persistent lockout.
	createRec := doJSON(t, srv, http.MethodPost, "/api/v1/users", adminCk, map[string]any{
		"email":        "lockout.victim@acme.demo",
		"display_name": "Lockout Test Operator",
		"role":         "operator",
		"password":     "CorrectPass!2026",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	// 1. Five consecutive bad passwords trigger persistent SQLite lockout.
	for i := 0; i < 5; i++ {
		rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
			"email":    "lockout.victim@acme.demo",
			"password": "WrongPassword!999",
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}

	// 2. Simulate a fresh server restart by resetting in-memory limiters completely!
	srv.Auth.SetRateLimiters(
		auth.NewLoginRateLimiter(50, time.Minute),
		auth.NewLoginRateLimiter(50, time.Minute),
	)

	// 3. Even with the CORRECT password and empty in-memory limiters, SQLite lockout refuses with 423 Locked!
	lockedRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "lockout.victim@acme.demo",
		"password": "CorrectPass!2026",
	})
	if lockedRec.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked on locked account after restart, got %d: %s", lockedRec.Code, lockedRec.Body.String())
	}

	// Verify GET /api/v1/users exposes locked=true and failed_login_count=5.
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/users", adminCk, nil)
	var listOut struct {
		Users []auth.User `json:"users"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	foundLocked := false
	for _, u := range listOut.Users {
		if u.ID == created.User.ID {
			if !u.Locked || u.FailedLoginCount != 5 || u.LockedUntil == "" {
				t.Fatalf("expected user locked=true failed=5 in users list, got %+v", u)
			}
			foundLocked = true
		}
	}
	if !foundLocked {
		t.Fatalf("created user missing from GET /api/v1/users")
	}

	// 4. Operator cannot unlock (403); admin unlocks cleanly -> audits user.unlocked!
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/users/"+created.User.ID+"/unlock", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator unlock, got %d", rec.Code)
	}
	unlockRec := doJSON(t, srv, http.MethodPost, "/api/v1/users/"+created.User.ID+"/unlock", adminCk, nil)
	if unlockRec.Code != http.StatusOK {
		t.Fatalf("admin unlock failed: %d %s", unlockRec.Code, unlockRec.Body.String())
	}
	var unlockOut struct {
		User     auth.User `json:"user"`
		Unlocked bool      `json:"unlocked"`
	}
	_ = json.Unmarshal(unlockRec.Body.Bytes(), &unlockOut)
	if !unlockOut.Unlocked || unlockOut.User.Locked || unlockOut.User.FailedLoginCount != 0 {
		t.Fatalf("unexpected unlock response: %+v", unlockOut)
	}

	// 5. Correct password now succeeds immediately.
	okRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "lockout.victim@acme.demo",
		"password": "CorrectPass!2026",
	})
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 after admin unlock, got %d: %s", okRec.Code, okRec.Body.String())
	}

	// Verify audit ledger recorded auth.account_locked, auth.account_locked_refused, and user.unlocked.
	ctx := context.Background()
	for _, act := range []string{"auth.account_locked", "auth.account_locked_refused", "user.unlocked"} {
		evs, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: act}, false)
		if err != nil || len(evs) < 1 {
			t.Fatalf("expected audit event %q, got len=%d err=%v", act, len(evs), err)
		}
	}
}
