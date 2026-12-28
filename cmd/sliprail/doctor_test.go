package main

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestDoctorHardenedProductionPassAndStrictMode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hardened.db")
	recDir := filepath.Join(dir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	// Keep the live WAL store open during evaluateDoctor to verify active WAL visibility!
	defer st.Close()
	auditLog := audit.NewLogger(st, hmacKey)
	c, _ := vault.NewCipher(vaultKey)
	br := broker.NewBroker(st, c, auditLog)
	if _, err := br.InitOrRotateSSHCA(ctx, broker.ActorContext{Email: "carol@acme.au", Role: "admin"}, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}
	logBackup(dbPath, "a copy", hmacKey, nil)

	hardenedCfg := &config.Config{
		BaseURL:                "https://pam.acme.com.au",
		OrgName:                "Acme IT Pty Ltd",
		DataResidency:          "Australia (Sydney)",
		DBPath:                 dbPath,
		RecordingsDir:          recDir,
		AuthMode:               config.AuthModeOIDC,
		DemoMode:               false,
		AllowSelfApproval:      false,
		CookieSecure:           true,
		SSHIdleTimeout:         15 * time.Minute,
		AccessInactivityDays:   45,
		AccessRevalidationDays: 365,
		MaxRecordingBytes:      64 * 1024 * 1024,
		EncryptRecordings:      true,
		AuditSinkURL:           "https://sentinel.au.internal/ingest",
		AuditSinkFormat:        "jsonl",
		VaultKey:               vaultKey,
		AuditHMACKey:           hmacKey,
	}

	report := evaluateDoctor(ctx, hardenedCfg, nil, "", "")
	if report.OverallStatus != "pass" || report.Failures != 0 || report.Warnings != 0 {
		t.Fatalf("expected hardened config to pass with 0 warnings and 0 failures, got: %+v", report)
	}
	if report.Passed != 20 {
		t.Fatalf("expected all 20 checks passing, got %d", report.Passed)
	}
}

func TestDoctorDetectsInsecureConfigAndAuditTampering(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tampered.db")
	recDir := filepath.Join(dir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	if _, err := auditLog.Record(ctx, audit.Entry{
		Action:     "target.created",
		ActorEmail: "carol@acme.demo",
		TargetName: "prod-db-01",
	}); err != nil {
		t.Fatalf("record audit event: %v", err)
	}
	// Deliberately tamper with the stored audit event and insert a 120-day-old stale credential!
	if _, err := st.DB().ExecContext(ctx, `UPDATE audit_events SET target_name = 'tampered-db' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper audit event: %v", err)
	}
	staleTS := store.FormatTime(store.NowUTC().Add(-120 * 24 * time.Hour))
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO credentials (id, name, provider, kind, username, created_at, rotated_at)
		VALUES ('cred-stale-1', 'old-static-key', 'local', 'ssh_password', 'opsadmin', ?, ?)`, staleTS, staleTS); err != nil {
		t.Fatalf("insert stale credential: %v", err)
	}
	futureLock := store.FormatTime(store.NowUTC().Add(30 * time.Minute))
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, role, auth_provider, enabled, created_at, updated_at, failed_login_count, locked_until)
		VALUES ('user-locked-1', 'locked@acme.demo', 'Locked User', 'operator', 'local', 1, ?, ?, 5, ?)`, staleTS, staleTS, futureLock); err != nil {
		t.Fatalf("insert locked user: %v", err)
	}
	st.Close()

	// Loose vault.key file permissions (0644) must fail vault.master_key check!
	if err := os.WriteFile(filepath.Join(dir, "vault.key"), []byte("placeholder\n"), 0o644); err != nil {
		t.Fatalf("write loose vault.key: %v", err)
	}

	insecureCfg := &config.Config{
		BaseURL:           "http://localhost:8080",
		OrgName:           "Demo Org",
		DataResidency:     "Australia",
		DBPath:            dbPath,
		RecordingsDir:     recDir,
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		AllowSelfApproval: true, // MUST fail
		CookieSecure:      false,
		SSHIdleTimeout:    30 * time.Minute,
		MaxRecordingBytes: 64 * 1024 * 1024,
	}

	report := evaluateDoctor(ctx, insecureCfg, nil, "", "")
	if report.OverallStatus != "fail" {
		t.Fatalf("expected overall fail status, got %s", report.OverallStatus)
	}

	statusByID := make(map[string]string, len(report.Checks))
	for _, chk := range report.Checks {
		statusByID[chk.ID] = chk.Status
	}
	for _, mustFail := range []string{"pam.separation_of_duties", "vault.master_key", "audit.hash_chain"} {
		if statusByID[mustFail] != "fail" {
			t.Fatalf("expected check %s to fail, got %q (all=%+v)", mustFail, statusByID[mustFail], statusByID)
		}
	}
	for _, mustWarn := range []string{"auth.mode_and_demo", "auth.cookie_secure", "audit.hmac_key", "audit.siem_sink", "ssh.idle_timeout", "ssh.user_ca", "vault.credential_freshness", "auth.account_lockouts"} {
		if statusByID[mustWarn] != "warn" {
			t.Fatalf("expected check %s to warn, got %q", mustWarn, statusByID[mustWarn])
		}
	}

	// Verify CLI exit codes with runDoctor directly on the tampered DB!
	if code := runDoctor([]string{"--db", dbPath, "--recordings-dir", recDir, "--json"}); code != 1 {
		t.Fatalf("expected runDoctor exit code 1 on tampered DB, got %d", code)
	}
}
