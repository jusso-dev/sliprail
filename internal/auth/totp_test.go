package auth_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestTOTPRFC6238VectorsAndAntiReplay(t *testing.T) {
	// RFC 6238 Appendix B SHA1 test secret: ASCII "12345678901234567890"
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

	// RFC 6238 Table 1 (6-digit truncation of 8-digit vectors):
	// t=59 (step 1) -> 94287082 -> 6-digit "287082"
	// t=1111111109 (step 37037036) -> 07081804 -> 6-digit "081804"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1234567890, "005924"},
	}
	for _, tc := range cases {
		got, err := auth.ComputeTOTP(secret, tc.unix/30)
		if err != nil {
			t.Fatalf("ComputeTOTP(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("ComputeTOTP(unix=%d) = %s, want %s", tc.unix, got, tc.want)
		}
	}

	now := time.Unix(1700000010, 0).UTC()
	step := now.Unix() / 30
	code, err := auth.ComputeTOTP(secret, step)
	if err != nil {
		t.Fatalf("compute live code: %v", err)
	}

	// First verification succeeds and returns matched step.
	matchedStep, ok := auth.VerifyTOTP(secret, code, now, 0)
	if !ok || matchedStep != step {
		t.Fatalf("expected valid TOTP at step %d, got ok=%v step=%d", step, ok, matchedStep)
	}

	// Anti-replay: reusing the exact same code at lastUsedStep == matchedStep MUST fail!
	if _, ok := auth.VerifyTOTP(secret, code, now, matchedStep); ok {
		t.Fatalf("expected replayed TOTP code in same window to be rejected")
	}

	// Next time step succeeds.
	nextCode, _ := auth.ComputeTOTP(secret, step+1)
	nextMatched, ok := auth.VerifyTOTP(secret, nextCode, now.Add(30*time.Second), matchedStep)
	if !ok || nextMatched != step+1 {
		t.Fatalf("expected next step TOTP to succeed, got ok=%v step=%d", ok, nextMatched)
	}

	uri := auth.BuildOTPAuthURI("Sliprail", "carol@acme.demo", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %q", uri)
	}
	colonURI := auth.BuildOTPAuthURI("Sliprail: Sydney\nOps", "carol@acme.demo", secret)
	if strings.Contains(colonURI, "%0A") || !strings.Contains(colonURI, "issuer=Sliprail-+SydneyOps") {
		t.Fatalf("expected issuer colon/control chars sanitised in otpauth URI, got %q", colonURI)
	}

	// Empty secret, short (<80-bit) secret, and negative time step must all fail closed.
	if _, err := auth.ComputeTOTP("", 1); err == nil {
		t.Fatalf("expected empty TOTP secret to be rejected")
	}
	if _, err := auth.ComputeTOTP("MZXW6", 1); err == nil {
		t.Fatalf("expected short (<80-bit) TOTP secret to be rejected")
	}
	if _, err := auth.ComputeTOTP(secret, -1); err == nil {
		t.Fatalf("expected negative TOTP time step to be rejected")
	}
	if _, ok := auth.VerifyTOTP("", "000000", now, 0); ok {
		t.Fatalf("expected VerifyTOTP to reject empty secret")
	}
}

func TestPasswordLengthAndArgon2idParameterBounds(t *testing.T) {
	if _, err := auth.HashPassword(strings.Repeat("A", 1025)); err == nil {
		t.Fatalf("expected >1024-byte password to fail HashPassword")
	}
	validHash, err := auth.HashPassword("Str0ngPass!2026")
	if err != nil {
		t.Fatalf("hash valid password: %v", err)
	}
	if auth.VerifyPassword(strings.Repeat("A", 1025), validHash) {
		t.Fatalf("expected >1024-byte password to fail VerifyPassword")
	}
	// Crafted extreme Argon2id parameters must fail fast without allocating huge memory.
	badMemHash := "$argon2id$v=19$m=99999999,t=999,p=64$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"
	if auth.VerifyPassword("anything", badMemHash) {
		t.Fatalf("expected extreme Argon2id parameters to fail VerifyPassword")
	}
	if !auth.VerifyPassword("Str0ngPass!2026", validHash) {
		t.Fatalf("expected valid password to verify")
	}
}

func TestConcurrentTOTPReplayRejectedAndPrivilegeDemotionRevokesSessions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth-race.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		AuthMode:   config.AuthModeLocal,
		DemoMode:   false,
		SessionTTL: time.Hour,
		VaultKey:   bytes.Repeat([]byte{0x77}, 32),
	}
	auditLog := audit.NewLogger(st, nil)
	svc := auth.NewService(st, cfg, auditLog)

	admin1, err := svc.CreateLocalUser(ctx, "admin1@acme.au", "Admin One", auth.RoleAdmin, "quokka-billabong-teapot")
	if err != nil {
		t.Fatalf("create admin1: %v", err)
	}
	admin2, err := svc.CreateLocalUser(ctx, "admin2@acme.au", "Admin Two", auth.RoleAdmin, "quokka-billabong-teapot")
	if err != nil {
		t.Fatalf("create admin2: %v", err)
	}

	// Enrol TOTP MFA on admin2 using a step 1 period behind now so we can immediately test current step login.
	enrol, err := svc.BeginTOTPEnrolment(ctx, admin2)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	curStep := time.Now().UTC().Unix() / 30
	confirmCode, err := auth.ComputeTOTP(enrol.Secret, curStep-1)
	if err != nil {
		t.Fatalf("compute confirm code: %v", err)
	}
	if err := svc.ConfirmTOTPEnrolment(ctx, admin2, "127.0.0.1", confirmCode); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}

	// 1. Six concurrent logins presenting the EXACT SAME live 6-digit TOTP code -> strictly 1 may succeed!
	liveCode, err := auth.ComputeTOTP(enrol.Secret, curStep)
	if err != nil {
		t.Fatalf("compute live code: %v", err)
	}
	const attempts = 6
	var succeeded atomic.Int32
	var mfaDenied atomic.Int32
	var wg sync.WaitGroup
	var winningToken string
	var tokMu sync.Mutex
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, tok, _, lErr := svc.AuthenticateLocalWithTOTP(ctx, admin2.Email, "quokka-billabong-teapot", liveCode, "127.0.0.1", "sliprail-test/1.0")
			if lErr == nil {
				succeeded.Add(1)
				tokMu.Lock()
				winningToken = tok
				tokMu.Unlock()
				return
			}
			if errors.Is(lErr, auth.ErrInvalidMFACode) {
				mfaDenied.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 {
		t.Fatalf("expected strictly 1 concurrent TOTP login to succeed, got %d (denied=%d)", succeeded.Load(), mfaDenied.Load())
	}
	if mfaDenied.Load() != attempts-1 {
		t.Fatalf("expected %d concurrent replay attempts rejected with ErrInvalidMFACode, got %d", attempts-1, mfaDenied.Load())
	}

	// 2. Demoting admin2 from admin -> approver must immediately revoke admin2's active session!
	if _, err := svc.AuthenticateSession(ctx, winningToken); err != nil {
		t.Fatalf("expected winning session valid before demotion: %v", err)
	}
	approverRole := auth.RoleApprover
	if _, err := svc.UpdateUser(ctx, admin1, "127.0.0.1", admin2.ID, &approverRole, nil); err != nil {
		t.Fatalf("demote admin2 -> approver: %v", err)
	}
	if _, err := svc.AuthenticateSession(ctx, winningToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("expected admin2 session revoked immediately upon admin -> approver demotion, got err=%v", err)
	}

	// 3. Atomic persistent lockout increment under concurrent failed logins (no lost updates).
	victim, err := svc.CreateLocalUser(ctx, "victim@acme.au", "Victim User", auth.RoleOperator, "quokka-windmill-teapot")
	if err != nil {
		t.Fatalf("create victim: %v", err)
	}
	var lockWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		lockWG.Add(1)
		go func() {
			defer lockWG.Done()
			_, _, _, _ = svc.AuthenticateLocal(ctx, victim.Email, "WrongPass!999", "127.0.0.1", "spray/1.0")
		}()
	}
	lockWG.Wait()
	reloaded, err := svc.GetUserByID(ctx, victim.ID)
	if err != nil {
		t.Fatalf("reload victim: %v", err)
	}
	if !reloaded.Locked || reloaded.FailedLoginCount < 5 {
		t.Fatalf("expected concurrent wrong-password spray to lock victim atomically (>=5 failures), got locked=%v count=%d", reloaded.Locked, reloaded.FailedLoginCount)
	}
}
