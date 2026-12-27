package api_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
)

func TestLocalTOTPMFAEnrolmentLoginReplayAndKeyRotation(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")

	// Create a dedicated local admin account for clean TOTP MFA E2E testing.
	createRec := doJSON(t, srv, http.MethodPost, "/api/v1/users", adminCk, map[string]any{
		"email":        "mfa.user@acme.demo",
		"display_name": "MFA Test User",
		"role":         "operator",
		"password":     "Str0ngLocalPass!2026",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	// 1. Sign in with password before MFA is enrolled.
	loginRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "mfa.user@acme.demo",
		"password": "Str0ngLocalPass!2026",
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("initial login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var userCk *http.Cookie
	for _, ck := range loginRec.Result().Cookies() {
		if ck.Name == auth.SessionCookieName {
			userCk = ck
		}
	}

	// 2. Begin TOTP enrolment.
	enrolRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/mfa/enroll", userCk, nil)
	if enrolRec.Code != http.StatusOK {
		t.Fatalf("mfa enroll failed: %d %s", enrolRec.Code, enrolRec.Body.String())
	}
	var enrolOut struct {
		Enrolment auth.TOTPEnrolment `json:"enrolment"`
	}
	_ = json.Unmarshal(enrolRec.Body.Bytes(), &enrolOut)
	if enrolOut.Enrolment.Secret == "" {
		t.Fatalf("expected non-empty TOTP secret")
	}

	// Confirm enrolment using step-1 so current step remains unused for login right after!
	curStep := time.Now().UTC().Unix() / 30
	confirmCode, err := auth.ComputeTOTP(enrolOut.Enrolment.Secret, curStep-1)
	if err != nil {
		t.Fatalf("compute confirm code: %v", err)
	}
	confirmRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/mfa/confirm", userCk, map[string]string{
		"code": confirmCode,
	})
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("mfa confirm failed: %d %s", confirmRec.Code, confirmRec.Body.String())
	}

	// 3. Password-only login must now return 401 with mfa_required=true!
	noCodeRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "mfa.user@acme.demo",
		"password": "Str0ngLocalPass!2026",
	})
	if noCodeRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when TOTP code omitted, got %d", noCodeRec.Code)
	}
	var mfaErrBody struct {
		MFARequired bool `json:"mfa_required"`
	}
	_ = json.Unmarshal(noCodeRec.Body.Bytes(), &mfaErrBody)
	if !mfaErrBody.MFARequired {
		t.Fatalf("expected mfa_required=true in 401 body: %s", noCodeRec.Body.String())
	}

	// 4. Login with live TOTP code (curStep) succeeds!
	liveCode, _ := auth.ComputeTOTP(enrolOut.Enrolment.Secret, curStep)
	okLoginRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":     "mfa.user@acme.demo",
		"password":  "Str0ngLocalPass!2026",
		"totp_code": liveCode,
	})
	if okLoginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid TOTP code, got %d: %s", okLoginRec.Code, okLoginRec.Body.String())
	}

	// 5. Replay attack: submitting the exact same 6-digit code again MUST be rejected (401)!
	replayRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":     "mfa.user@acme.demo",
		"password":  "Str0ngLocalPass!2026",
		"totp_code": liveCode,
	})
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 rejecting replayed TOTP code, got %d", replayRec.Code)
	}

	// 5b. MFA downgrade attack: calling /api/v1/auth/mfa/enroll while MFA is ALREADY active MUST fail (400)
	// and MUST NOT silently disable existing MFA!
	reEnrolRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/mfa/enroll", userCk, nil)
	if reEnrolRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing re-enrolment while MFA is active, got %d: %s", reEnrolRec.Code, reEnrolRec.Body.String())
	}
	stillMFARec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "mfa.user@acme.demo",
		"password": "Str0ngLocalPass!2026",
	})
	if stillMFARec.Code != http.StatusUnauthorized {
		t.Fatalf("MFA was silently disabled by re-enroll attempt! got login code %d", stillMFARec.Code)
	}

	// 6. Verify vault master key rotation atomically re-encrypts enrolled user TOTP secrets too!
	newKey := make([]byte, 32)
	_, _ = rand.Read(newKey)
	if _, err := broker.RotateMasterKey(ctx, st, srv.Audit, srv.Cfg.VaultKey, newKey); err != nil {
		t.Fatalf("RotateMasterKey with enrolled user TOTP failed: %v", err)
	}
	// Rotate back so server's in-memory cipher stays aligned for admin recovery test.
	if _, err := broker.RotateMasterKey(ctx, st, srv.Audit, newKey, srv.Cfg.VaultKey); err != nil {
		t.Fatalf("RotateMasterKey round-trip back failed: %v", err)
	}

	// 7. Admin recovery disable clears MFA cleanly and returns the target user (not the admin).
	disRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/mfa/disable", adminCk, map[string]string{
		"user_id": created.User.ID,
	})
	if disRec.Code != http.StatusOK {
		t.Fatalf("admin MFA recovery disable failed: %d %s", disRec.Code, disRec.Body.String())
	}
	var disOut struct {
		User auth.User `json:"user"`
	}
	_ = json.Unmarshal(disRec.Body.Bytes(), &disOut)
	if disOut.User.ID != created.User.ID || disOut.User.TOTPEnabled {
		t.Fatalf("expected admin MFA disable to return target user %s with totp_enabled=false, got %+v", created.User.ID, disOut.User)
	}
	afterDisRec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "mfa.user@acme.demo",
		"password": "Str0ngLocalPass!2026",
	})
	if afterDisRec.Code != http.StatusOK {
		t.Fatalf("expected password login to work after admin MFA reset, got %d", afterDisRec.Code)
	}

	ver, err := srv.Audit.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after MFA E2E: err=%v ver=%+v", err, ver)
	}
}
