package main

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestRecoverAdmin(t *testing.T) {
	ctx := context.Background()
	const oldPassword, newPassword = "quokka-lantern-teapot", "magpie-harbour-wattle"
	key := make([]byte, 32)
	key[0] = 1
	db := filepath.Join(t.TempDir(), "recover.db")

	// withServer opens the database the way a running server would, then closes it again.
	withServer := func(fn func(*auth.Service, *audit.Logger, *store.Store)) {
		t.Helper()
		st, err := store.Open(db)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		defer st.Close()
		ledger := audit.NewLogger(st, key)
		fn(auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour}, ledger), ledger, st)
	}
	signIn := func(svc *auth.Service, email, password string) error {
		_, _, _, err := svc.AuthenticateLocal(ctx, email, password, "127.0.0.1", "test")
		return err
	}
	withServer(func(svc *auth.Service, _ *audit.Logger, st *store.Store) {
		if _, err := svc.CreateLocalUser(ctx, "ops@acme.au", "Ops", auth.RoleOperator, oldPassword); err != nil {
			t.Fatalf("create user: %v", err)
		}
		if err := signIn(svc, "ops@acme.au", oldPassword); err != nil { // leaves a signed event behind
			t.Fatalf("sign in: %v", err)
		}
		if _, err := st.DB().Exec(`UPDATE users SET enabled = 0, disabled_reason = 'administrator', locked_until = '2099-01-01T00:00:00.000Z', totp_enabled = 1`); err != nil {
			t.Fatal(err)
		}
	})

	t.Setenv("SLIPRAIL_RECOVERY_PASSWORD", newPassword)
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", "")
	args := []string{"--db", db, "--email", "OPS@acme.au", "--reset-mfa"}
	if code := runRecoverAdmin(args); code != 1 {
		t.Fatalf("recovery without the signing key must be refused, got exit %d", code)
	}
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(key))
	t.Setenv("SLIPRAIL_RECOVERY_PASSWORD", "short")
	if code := runRecoverAdmin(args); code != 1 {
		t.Fatalf("a weak password must be refused, got exit %d", code)
	}
	withServer(func(svc *auth.Service, _ *audit.Logger, _ *store.Store) {
		if err := signIn(svc, "ops@acme.au", newPassword); err == nil {
			t.Fatalf("a refused recovery must not change anything")
		}
	})

	t.Setenv("SLIPRAIL_RECOVERY_PASSWORD", newPassword)
	if code := runRecoverAdmin(args); code != 0 {
		t.Fatalf("recover existing account: exit %d", code)
	}
	if code := runRecoverAdmin([]string{"--db", db, "--email", "new.admin@acme.au"}); code != 0 {
		t.Fatalf("recover by creating an account: exit %d", code)
	}
	withServer(func(svc *auth.Service, ledger *audit.Logger, _ *store.Store) {
		for _, email := range []string{"ops@acme.au", "new.admin@acme.au"} {
			if err := signIn(svc, email, newPassword); err != nil {
				t.Errorf("%s cannot sign in after recovery: %v", email, err)
			}
		}
		users, err := svc.ListUsers(ctx)
		if err != nil || len(users) != 2 || users[0].Role != auth.RoleAdmin || users[1].Role != auth.RoleAdmin {
			t.Errorf("expected two administrators, got %+v (err=%v)", users, err)
		}
		if res, err := ledger.VerifyChain(ctx); err != nil || !res.Valid {
			t.Errorf("recovery broke the ledger: %+v (err=%v)", res, err)
		}
		if events, err := ledger.Query(ctx, audit.QueryFilter{Action: "user.admin_recovered", Limit: 5}, false); err != nil || len(events) != 2 || events[0].Severity != "critical" {
			t.Errorf("expected two critical recovery events, got %+v (err=%v)", events, err)
		}
	})
}

// The new password is of no use while the server accepts only the identity provider.
func TestRecoverAdminSaysWhenPasswordsAreOff(t *testing.T) {
	db := filepath.Join(t.TempDir(), "sliprail.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	t.Setenv("SLIPRAIL_DB_PATH", db)
	t.Setenv("SLIPRAIL_RECOVERY_PASSWORD", "quokka-ferry-teapot-9")
	for mode, want := range map[string]string{"oidc": "SLIPRAIL_AUTH_MODE=hybrid", "hybrid": "can now sign in"} {
		t.Setenv("SLIPRAIL_AUTH_MODE", mode)
		if out := captureStdout(t, func() {
			if code := runRecoverAdmin([]string{"--email", "you@example.com.au"}); code != 0 {
				t.Errorf("exit %d", code)
			}
		}); !strings.Contains(out, want) {
			t.Errorf("%s: got %q", mode, out)
		}
	}
}

// captureStdout returns what fn prints. It must be short, because nothing reads it until fn has ended.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
