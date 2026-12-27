package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jusso-dev/sliprail/internal/auth"
)

func TestAdminLocalPasswordResetAndActiveSessionCount(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// 1. Create a local operator account and sign them in.
	createRec := doJSON(t, srv, http.MethodPost, "/api/v1/users", adminCk, map[string]any{
		"email":        "sam.reset@acme.au",
		"display_name": "Sam Reset",
		"role":         "operator",
		"password":     "OldStrongPass!2026",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create user status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var createOut struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &createOut)

	loginLocal := func(email, pw string) (*http.Cookie, int) {
		b, _ := json.Marshal(map[string]string{"email": email, "password": pw})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(b)))
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == auth.SessionCookieName {
				return ck, rec.Code
			}
		}
		return nil, rec.Code
	}

	samOldCk, stCode := loginLocal("sam.reset@acme.au", "OldStrongPass!2026")
	if stCode != http.StatusOK || samOldCk == nil {
		t.Fatalf("expected local login 200, got %d", stCode)
	}

	// 2. Listing users must report ActiveAuthSessions == 1 for Sam.
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/users", adminCk, nil)
	var listOut struct {
		Users []auth.User `json:"users"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	foundSam := false
	for _, u := range listOut.Users {
		if u.ID == createOut.User.ID {
			foundSam = true
			if u.ActiveAuthSessions != 1 {
				t.Fatalf("expected 1 active auth session for Sam, got %d", u.ActiveAuthSessions)
			}
		}
	}
	if !foundSam {
		t.Fatalf("Sam not found in user listing")
	}

	// 3. Operator cannot reset passwords (403); short password (<10 chars) is rejected (400).
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/users/"+createOut.User.ID+"/reset-password", opCk, map[string]string{"password": "NewStrongPass!2026"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator password reset, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/users/"+createOut.User.ID+"/reset-password", adminCk, map[string]string{"password": "short"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d", rec.Code)
	}

	// 4. Admin resets password -> existing session cookie is revoked immediately!
	resetRec := doJSON(t, srv, http.MethodPost, "/api/v1/users/"+createOut.User.ID+"/reset-password", adminCk, map[string]string{
		"password": "BrandNewStrongPass!2026",
	})
	if resetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 password reset, got %d: %s", resetRec.Code, resetRec.Body.String())
	}
	if meRec := doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", samOldCk, nil); meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie invalidated (401) after password reset, got %d", meRec.Code)
	}
	if _, oldCode := loginLocal("sam.reset@acme.au", "OldStrongPass!2026"); oldCode != http.StatusUnauthorized {
		t.Fatalf("expected old password rejected (401), got %d", oldCode)
	}
	if newCk, newCode := loginLocal("sam.reset@acme.au", "BrandNewStrongPass!2026"); newCode != http.StatusOK || newCk == nil {
		t.Fatalf("expected new password login 200, got %d", newCode)
	}
}
