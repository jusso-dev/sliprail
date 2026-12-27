package seed

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestSeedDemoEstateIdempotentAndRespectsDemoMode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "seed.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1:8080",
		AuthMode:      config.AuthModeLocal,
		DemoMode:      false,
		SessionTTL:    time.Hour,
		RecordingsDir: filepath.Join(dir, "recordings"),
		DemoSSHHost:   "127.0.0.1",
		DemoSSHPort:   2222,
		VaultKey:      key,
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)

	// 1. DemoMode=false must be a complete no-op.
	if err := SeedDemoEstate(ctx, cfg, authSvc, br, pamSvc); err != nil {
		t.Fatalf("SeedDemoEstate with DemoMode=false: %v", err)
	}
	if targets, err := pamSvc.ListTargets(ctx); err != nil || len(targets) != 0 {
		t.Fatalf("expected 0 targets when DemoMode=false, got len=%d err=%v", len(targets), err)
	}

	// 2. Enable DemoMode, seed users + estate, verify expected sovereign Australian inventory and idempotency.
	cfg.DemoMode = true
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	if err := SeedDemoEstate(ctx, cfg, authSvc, br, pamSvc); err != nil {
		t.Fatalf("SeedDemoEstate first run: %v", err)
	}
	targets, err := pamSvc.ListTargets(ctx)
	if err != nil {
		t.Fatalf("list targets: %v", err)
	}
	if len(targets) != 5 {
		t.Fatalf("expected 5 seeded demo targets, got %d", len(targets))
	}
	creds, err := br.List(ctx)
	if err != nil {
		t.Fatalf("list credentials: %v", err)
	}
	if len(creds) != 4 {
		t.Fatalf("expected 4 seeded credentials (local/keyring/akv), got %d", len(creds))
	}

	// Verify placeholder AWS role ARN uses official example account ID (123456789012).
	for _, tgt := range targets {
		if tgt.Protocol == pam.ProtocolCloudCLI {
			if arn := tgt.Metadata["role_arn"]; !strings.Contains(arn, ":123456789012:") {
				t.Fatalf("expected placeholder AWS account ID 123456789012 in demo role_arn, got %q", arn)
			}
		}
	}

	// 3. Running SeedDemoEstate again must be strictly idempotent.
	if err := SeedDemoEstate(ctx, cfg, authSvc, br, pamSvc); err != nil {
		t.Fatalf("SeedDemoEstate second run: %v", err)
	}
	if targetsAgain, _ := pamSvc.ListTargets(ctx); len(targetsAgain) != 5 {
		t.Fatalf("expected 5 targets after idempotent re-seed, got %d", len(targetsAgain))
	}
	if credsAgain, _ := br.List(ctx); len(credsAgain) != 4 {
		t.Fatalf("expected 4 credentials after idempotent re-seed, got %d", len(credsAgain))
	}

	// 4. Deleting all targets while keeping existing demo credentials and re-running SeedDemoEstate must succeed cleanly.
	users, err := authSvc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	var admin *auth.User
	for i := range users {
		if users[i].Role == auth.RoleAdmin {
			admin = &users[i]
			break
		}
	}
	for _, tgt := range targets {
		if err := pamSvc.DeleteTarget(ctx, admin, "127.0.0.1", tgt.ID); err != nil {
			t.Fatalf("delete demo target %s: %v", tgt.Name, err)
		}
	}
	if err := SeedDemoEstate(ctx, cfg, authSvc, br, pamSvc); err != nil {
		t.Fatalf("SeedDemoEstate after clearing targets must reuse existing demo credentials, got: %v", err)
	}
	if reseeded, _ := pamSvc.ListTargets(ctx); len(reseeded) != 5 {
		t.Fatalf("expected 5 targets after re-seeding cleared inventory, got %d", len(reseeded))
	}
	if credsAfter, _ := br.List(ctx); len(credsAfter) != 4 {
		t.Fatalf("expected 4 credentials preserved after re-seed, got %d", len(credsAfter))
	}

	if ver, err := auditLog.VerifyChain(ctx); err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after demo seeding: err=%v ver=%+v", err, ver)
	}
}
