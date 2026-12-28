package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestRestoreCheckCLIFullDRDrillAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "prod.db")
	recDir := filepath.Join(tmpDir, "recordings")
	backupPath := filepath.Join(tmpDir, "backups", "prod-backup.db")

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	wrongVaultKey := make([]byte, 32)
	_, _ = rand.Read(wrongVaultKey)
	hmacKey := []byte("sliprail-dr-hmac-test-secret-32b")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}

	cfg := &config.Config{
		DBPath:        dbPath,
		RecordingsDir: recDir,
		AuthMode:      config.AuthModeLocal,
		SessionTTL:    time.Hour,
		VaultKey:      vaultKey,
		AuditHMACKey:  hmacKey,
	}
	auditLog := audit.NewLogger(st, hmacKey)
	authSvc := auth.NewService(st, cfg, auditLog)
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "Str0ngPass!2026")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	// Enrol and confirm TOTP so an encrypted user TOTP secret exists in the database.
	enrol, err := authSvc.BeginTOTPEnrolment(ctx, admin)
	if err != nil {
		t.Fatalf("begin totp: %v", err)
	}
	step := time.Now().UTC().Unix() / 30
	code, _ := auth.ComputeTOTP(enrol.Secret, step)
	if err := authSvc.ConfirmTOTPEnrolment(ctx, admin, "127.0.0.1", code); err != nil {
		t.Fatalf("confirm totp: %v", err)
	}

	c, _ := vault.NewCipher(vaultKey)
	br := broker.NewBroker(st, c, auditLog)
	actor := broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}
	cred, err := br.Create(ctx, actor, broker.CreateInput{
		Name:     "dr-ssh-cred",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "opsadmin",
		Password: "secret-dr-password",
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	if _, err := br.InitOrRotateSSHCA(ctx, actor, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	pamSvc := pam.NewService(st, auditLog, false, vaultKey)
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:         "syd-dr-node-01",
		Protocol:     pam.ProtocolSSH,
		Hostname:     "10.10.0.10",
		Port:         22,
		Environment:  pam.EnvProduction,
		EAMTier:      0,
		CredentialID: cred.ID,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	rec, err := sshproxy.NewRecorder(recDir, "ses-dr-1", "DR test", 80, 24)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	_ = rec.WriteOutput([]byte("uptime\r\n"))
	recPath, recSHA, recBytes, err := rec.Close()
	if err != nil {
		t.Fatalf("close recorder: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, admin, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "DR restore verification test session",
		TicketRef:       "CHG-2026-DR01",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:              "ses-dr-1",
		GrantID:         req.ID,
		TargetID:        tgt.ID,
		TargetName:      tgt.Name,
		Protocol:        pam.ProtocolSSH,
		UserID:          admin.ID,
		UserEmail:       admin.Email,
		Status:          pam.SessionEnded,
		RecordingPath:   recPath,
		RecordingSHA256: recSHA,
		RecordingBytes:  recBytes,
		StartedAt:       store.FormatTime(store.NowUTC()),
		EndedAt:         store.FormatTime(store.NowUTC()),
		ExpiresAt:       store.FormatTime(store.NowUTC().Add(time.Hour)),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Take a verified online hot backup using the backup CLI.
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(hmacKey))
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(vaultKey))
	if rc := runBackup([]string{"--db", dbPath, "--out", backupPath}); rc != 0 {
		t.Fatalf("runBackup failed with rc=%d", rc)
	}
	_ = st.Close()

	// 1. Valid backup + correct vault key + correct HMAC key + intact recordings -> PASS (rc=0)!
	if rc := runRestoreCheck([]string{"--db", backupPath, "--recordings-dir", recDir, "--require-vault-key", "--json"}); rc != 0 {
		t.Fatalf("expected valid restore-check CLI to exit 0, got %d", rc)
	}
	rep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:          backupPath,
		RecordingsDir:   recDir,
		VaultKey:        vaultKey,
		HMACKey:         hmacKey,
		RequireVaultKey: true,
	})
	if !rep.Valid || !rep.SQLiteIntegrityOK || !rep.Audit.Valid || !rep.VaultChecked ||
		rep.VaultDecryption.LocalCredentialsChecked != 1 || !rep.VaultDecryption.SSHCAChecked ||
		rep.VaultDecryption.TOTPSecretsChecked != 1 || rep.RecordingsVerified != 1 {
		t.Fatalf("unexpected valid restore check report: %+v", rep)
	}

	// 2. Wrong vault master key must fail decryption drill!
	badVaultRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:          backupPath,
		RecordingsDir:   recDir,
		VaultKey:        wrongVaultKey,
		HMACKey:         hmacKey,
		RequireVaultKey: true,
	})
	if badVaultRep.Valid {
		t.Fatalf("expected wrong vault key to fail restore-check")
	}

	// 3. Wrong HMAC key must fail audit verification!
	badHMACRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:        backupPath,
		RecordingsDir: recDir,
		VaultKey:      vaultKey,
		HMACKey:       []byte("wrong-hmac-secret-key-for-dr-test"),
	})
	if badHMACRep.Valid {
		t.Fatalf("expected wrong HMAC key to fail restore-check")
	}

	// 4. Symlink inside backup recordings directory pointing outside must be rejected even if SHA-256 matches!
	origBytes, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatalf("read original recording: %v", err)
	}
	outsideCopy := filepath.Join(tmpDir, "outside-recording.cast")
	if err := os.WriteFile(outsideCopy, origBytes, 0o600); err != nil {
		t.Fatalf("write outside recording copy: %v", err)
	}
	if err := os.Remove(recPath); err != nil {
		t.Fatalf("remove original recording: %v", err)
	}
	if err := os.Symlink(outsideCopy, recPath); err != nil {
		t.Fatalf("symlink recording: %v", err)
	}
	symlinkRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:        backupPath,
		RecordingsDir: recDir,
		VaultKey:      vaultKey,
		HMACKey:       hmacKey,
	})
	if symlinkRep.Valid || symlinkRep.RecordingsCorrupted != 1 {
		t.Fatalf("expected symlink recording inside backup dir to fail restore-check, got %+v", symlinkRep)
	}
	_ = os.Remove(recPath)

	// 5. Corrupted .cast recording in backup recordings directory must fail!
	if err := os.WriteFile(recPath, []byte("tampered asciicast bytes"), 0o600); err != nil {
		t.Fatalf("corrupt recording: %v", err)
	}
	corruptRecRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:        backupPath,
		RecordingsDir: recDir,
		VaultKey:      vaultKey,
		HMACKey:       hmacKey,
	})
	if corruptRecRep.Valid || corruptRecRep.RecordingsCorrupted != 1 {
		t.Fatalf("expected corrupted recording to fail restore-check, got %+v", corruptRecRep)
	}

	// 6. Missing --recordings-dir and symlink --vault-key-file must both fail explicitly!
	missingDirRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:        backupPath,
		RecordingsDir: filepath.Join(tmpDir, "no-such-recordings-dir"),
		VaultKey:      vaultKey,
		HMACKey:       hmacKey,
	})
	if missingDirRep.Valid {
		t.Fatalf("expected nonexistent --recordings-dir to fail restore-check, got %+v", missingDirRep)
	}
	realKeyFile := filepath.Join(tmpDir, "real-vault.key")
	_ = os.WriteFile(realKeyFile, []byte(base64.StdEncoding.EncodeToString(vaultKey)+"\n"), 0o600)
	symlinkKeyFile := filepath.Join(tmpDir, "link-vault.key")
	if err := os.Symlink(realKeyFile, symlinkKeyFile); err != nil {
		t.Fatalf("symlink vault key: %v", err)
	}
	if rc := runRestoreCheck([]string{"--db", backupPath, "--vault-key-file", symlinkKeyFile}); rc != 2 {
		t.Fatalf("expected symlink --vault-key-file to fail with exit 2, got %d", rc)
	}

	// 7. Symlinked --recordings-dir must be rejected, and unpadded base64 HMAC keys must be accepted.
	symlinkRecDir := filepath.Join(tmpDir, "link-recordings")
	if err := os.Symlink(recDir, symlinkRecDir); err != nil {
		t.Fatalf("symlink recordings dir: %v", err)
	}
	symRecRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:        backupPath,
		RecordingsDir: symlinkRecDir,
		VaultKey:      vaultKey,
		HMACKey:       hmacKey,
	})
	if symRecRep.Valid {
		t.Fatalf("expected symlinked --recordings-dir to fail restore-check, got %+v", symRecRep)
	}
	t.Setenv("SLIPRAIL_TEST_UNPADDED_HMAC", base64.RawStdEncoding.EncodeToString(hmacKey))
	if rc := runRestoreCheck([]string{"--db", backupPath, "--vault-key-file", realKeyFile, "--hmac-key-env", "SLIPRAIL_TEST_UNPADDED_HMAC"}); rc != 0 {
		t.Fatalf("expected restore-check with unpadded base64 HMAC key to pass, got exit %d", rc)
	}

	// 8. Symlinked --db backup path and unpadded/bad-length --vault-key-file handling.
	symlinkDB := filepath.Join(tmpDir, "link-backup.db")
	if err := os.Symlink(backupPath, symlinkDB); err != nil {
		t.Fatalf("symlink backup db: %v", err)
	}
	symDBRep := RunRestoreCheck(ctx, RestoreCheckOptions{
		DBPath:   symlinkDB,
		VaultKey: vaultKey,
		HMACKey:  hmacKey,
	})
	if symDBRep.Valid {
		t.Fatalf("expected symlinked --db to fail restore-check, got %+v", symDBRep)
	}
	unpaddedKeyFile := filepath.Join(tmpDir, "unpadded-vault.key")
	_ = os.WriteFile(unpaddedKeyFile, []byte("  "+base64.RawStdEncoding.EncodeToString(vaultKey)+"\n"), 0o600)
	if rc := runRestoreCheck([]string{"--db", backupPath, "--vault-key-file", unpaddedKeyFile, "--hmac-key-env", "SLIPRAIL_TEST_UNPADDED_HMAC"}); rc != 0 {
		t.Fatalf("expected unpadded --vault-key-file to pass restore-check, got exit %d", rc)
	}
	shortKeyFile := filepath.Join(tmpDir, "short-vault.key")
	_ = os.WriteFile(shortKeyFile, []byte(base64.StdEncoding.EncodeToString([]byte("too-short-key"))), 0o600)
	if rc := runRestoreCheck([]string{"--db", backupPath, "--vault-key-file", shortKeyFile}); rc != 2 {
		t.Fatalf("expected short --vault-key-file to fail with exit 2, got %d", rc)
	}
}
