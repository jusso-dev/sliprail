package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestAccessReviewSuspendsAndRestoresOverHTTP(t *testing.T) {
	ctx := context.Background()
	srv, st := setupTestServer(t)
	defer st.Close()
	srv.Cfg.AccessInactivityDays = 45
	srv.Cfg.AccessRevalidationDays = 365

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	auditorCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	operatorCk := loginDemo(t, srv, "alice.operator@acme.demo")

	contractor, err := srv.Auth.CreateLocalUser(ctx, "contractor@acme.demo", "Contractor", auth.RoleOperator, "quokka-ironbark-teapot")
	if err != nil {
		t.Fatalf("create contractor: %v", err)
	}
	admin, err := srv.Auth.AuthenticateSession(ctx, adminCk.Value)
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	noApproval := false
	target, err := srv.PAM.CreateTarget(ctx, admin, "10.0.0.1", pam.TargetInput{
		Name: "syd-review-01", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.20", Port: 22,
		Environment: pam.EnvDevelopment, EAMTier: 2, RequireApproval: &noApproval,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	grant, err := srv.PAM.CreateRequest(ctx, contractor, "10.0.0.5", pam.CreateRequestInput{
		TargetID: target.ID, DurationMinutes: 30, Reason: "Patch the review host",
	})
	if err != nil || grant.Status != pam.RequestApproved {
		t.Fatalf("expected auto-approved grant, got %+v (err=%v)", grant, err)
	}
	old := store.FormatTime(time.Now().AddDate(0, 0, -60))
	if _, err := st.DB().Exec(`UPDATE users SET created_at = ?, last_login_at = '' WHERE id = ?`, old, contractor.ID); err != nil {
		t.Fatalf("backdate contractor: %v", err)
	}

	if _, err := srv.Auth.EnforceAccessPolicy(ctx); err != nil {
		t.Fatalf("enforce access policy: %v", err)
	}
	if got, err := srv.PAM.GetRequest(ctx, grant.ID); err != nil || got.Status != pam.RequestRevoked {
		t.Fatalf("suspending an account must revoke its live grant, got %+v (err=%v)", got, err)
	}
	login := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email": contractor.Email, "password": "quokka-ironbark-teapot",
	})
	if login.Code != http.StatusForbidden || !strings.Contains(login.Body.String(), "revalidated by an administrator") {
		t.Fatalf("expected a 403 that explains the suspension, got %d: %s", login.Code, login.Body.String())
	}

	if rec := doJSON(t, srv, http.MethodGet, "/api/v1/access-reviews", operatorCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("operators must not read the access review, got %d", rec.Code)
	}
	listed := doJSON(t, srv, http.MethodGet, "/api/v1/access-reviews", auditorCk, nil)
	var report auth.AccessReviewReport
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &report) != nil {
		t.Fatalf("auditor access review failed (%d): %s", listed.Code, listed.Body.String())
	}
	if report.Summary.Suspended != 1 || report.Policy.InactivityDays != 45 {
		t.Fatalf("unexpected review summary: %+v", report)
	}

	payload := map[string]any{"user_ids": []string{contractor.ID}, "note": "Contract extended to June"}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/access-reviews/revalidate", auditorCk, payload); rec.Code != http.StatusForbidden {
		t.Fatalf("auditors must not revalidate access, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/access-reviews/revalidate", adminCk, payload); rec.Code != http.StatusOK {
		t.Fatalf("admin revalidation failed (%d): %s", rec.Code, rec.Body.String())
	}
	login = doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email": contractor.Email, "password": "quokka-ironbark-teapot",
	})
	if login.Code != http.StatusOK {
		t.Fatalf("restored contractor must be able to sign in, got %d: %s", login.Code, login.Body.String())
	}

	_, bearer, err := srv.Auth.CreateAPIToken(ctx, admin, "10.0.0.1", "grc", []string{"compliance:read"}, 30)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/access-reviews", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("compliance:read token must read the access review, got %d: %s", rec.Code, rec.Body.String())
	}
}
