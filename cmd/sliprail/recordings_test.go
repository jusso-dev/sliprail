package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
)

// recordedSessions makes a database with two finished sessions: one from an earlier version, and one whose recording is encrypted.
func recordedSessions(t *testing.T, vaultKey []byte) (db, dir string) {
	t.Helper()
	ctx := context.Background()
	db, dir = filepath.Join(t.TempDir(), "sliprail.db"), filepath.Join(t.TempDir(), "recordings")
	t.Setenv("SLIPRAIL_RECORDINGS_DIR", dir)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := audit.NewLogger(st, nil)
	admin, err := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal}, l).CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "Str0ngPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	svc, no := pam.NewService(st, l, false, vaultKey), false
	target, err := svc.CreateTarget(ctx, admin, "", pam.TargetInput{Name: "syd-01", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.1", Port: 22, Environment: pam.EnvDevelopment, EAMTier: 2, RequireApproval: &no})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.CreateRequest(ctx, admin, "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: "Patch it"})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"plain", "encrypted"} {
		svc.EncryptRecordings(id == "encrypted")
		rec, key, err := sshproxy.StartRecording(svc, dir, id, "test", 80, 24, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := rec.WriteOutput([]byte("payroll of " + id + "\r\n")); err != nil {
			t.Fatal(err)
		}
		path, sha, size, err := rec.Close()
		if err != nil {
			t.Fatal(err)
		}
		now := store.FormatTime(store.NowUTC())
		if _, err := svc.CreateSession(ctx, pam.PAMSession{ID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH, UserID: admin.ID, UserEmail: admin.Email,
			Status: pam.SessionEnded, RecordingPath: path, RecordingKey: key, RecordingSHA256: sha, RecordingBytes: size, StartedAt: now, EndedAt: now, ExpiresAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	return db, dir
}

func filesOf(t *testing.T, dir string) (names, contents string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		names += filepath.Base(f) + " "
		contents += string(raw)
	}
	return names, contents
}

func TestEncryptRecordingsCommand(t *testing.T) {
	key, other := make([]byte, 32), []byte(strings.Repeat("k", 32))
	db, dir := recordedSessions(t, key)
	t.Setenv("SLIPRAIL_VAULT_KEY", "")
	if code := runEncryptRecordings([]string{"--db", db}); code != 2 {
		t.Errorf("without a vault key it gives %d", code)
	}
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	for range 2 { // the second time there is nothing left to do
		if code := runEncryptRecordings([]string{"--db", db}); code != 0 {
			t.Fatalf("it gives %d", code)
		}
		if names, contents := filesOf(t, dir); !regexp.MustCompile(`^encrypted\.cast plain\.\w{8}\.sealed\.cast $`).MatchString(names) || strings.Contains(contents, "payroll") {
			t.Fatalf("files %s", names)
		}
	}

	// Both can be read with the key, and with no other.
	names, _ := filesOf(t, dir)
	for _, name := range strings.Fields(names) {
		out := filepath.Join(t.TempDir(), "transcript.txt")
		if code := runTranscript([]string{"--file", filepath.Join(dir, name), "--db", db, "--out", out}); code != 0 {
			t.Errorf("%s: transcript gives %d", name, code)
		}
		if raw, err := os.ReadFile(out); err != nil || !strings.Contains(string(raw), "payroll of ") {
			t.Errorf("%s: %v\n%s", name, err, raw)
		}
		if code := runTranscript([]string{"--file", filepath.Join(dir, name), "--out", out + "2"}); code == 0 {
			t.Errorf("%s: transcript works without the database", name)
		}
		t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(other))
		if code := runTranscript([]string{"--file", filepath.Join(dir, name), "--db", db, "--out", out + "3"}); code == 0 {
			t.Errorf("%s: transcript works with another key", name)
		}
		t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	}
}

func TestRestoreCheckOfEncryptedRecordings(t *testing.T) {
	ctx, key := context.Background(), make([]byte, 32)
	db, dir := recordedSessions(t, key)
	if rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir, VaultKey: key}); !rep.Valid || rep.RecordingsVerified != 2 {
		t.Errorf("%+v", rep)
	}
	rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir})
	if rep.Valid || rep.RecordingsVerified != 1 || rep.RecordingsLocked != 1 || rep.RecordingsCorrupted != 0 || len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0], "needs the vault key") {
		t.Errorf("without the vault key: %+v", rep)
	}
	path := filepath.Join(dir, "encrypted.cast")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir, VaultKey: key}); rep.Valid || rep.RecordingsCorrupted != 1 {
		t.Errorf("a changed recording: %+v", rep)
	}

	// A backup from before recordings were encrypted has no column for their keys.
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`DELETE FROM pam_sessions WHERE id = 'encrypted'; ALTER TABLE pam_sessions DROP COLUMN recording_key; DELETE FROM schema_migrations WHERE version >= 24`); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir, VaultKey: key}); !rep.Valid || rep.RecordingsVerified != 1 || rep.SchemaVersion != 23 {
		t.Errorf("an earlier backup: %+v", rep)
	}
}

// After the vault key was changed, the new key opens the recordings, and the old one does not.
func TestRecordingsAfterTheVaultKeyWasChanged(t *testing.T) {
	ctx, before, after := context.Background(), make([]byte, 32), []byte(strings.Repeat("k", 32))
	db, dir := recordedSessions(t, before)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	_, files := filesOf(t, dir)
	if _, err := broker.RotateMasterKey(ctx, st, audit.NewLogger(st, nil), before, after); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, now := filesOf(t, dir); now != files {
		t.Error("the files have changed")
	}
	if rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir, VaultKey: after}); !rep.Valid || rep.RecordingsVerified != 2 {
		t.Errorf("with the new key: %+v", rep)
	}
	if rep := RunRestoreCheck(ctx, RestoreCheckOptions{DBPath: db, RecordingsDir: dir, VaultKey: before}); rep.Valid || rep.RecordingsVerified != 1 {
		t.Errorf("with the old key: %+v", rep)
	}
}

// An installation with only Entra ID, Key Vault and Keyring has nothing sealed with the vault key but recordings.
func TestWrongVaultKeyWithOnlyRecordings(t *testing.T) {
	key, wrong := make([]byte, 32), []byte(strings.Repeat("k", 32))
	db, dir := recordedSessions(t, key)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.CheckVaultKey(context.Background(), st, wrong); err == nil {
		t.Error("the server starts with a vault key that opens none of the recordings")
	}
	_ = st.Close()
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(wrong))
	if code := runRestoreCheck([]string{"--db", db, "--require-vault-key"}); code == 0 {
		t.Error("restore-check --require-vault-key accepts the wrong key")
	}
	code := runEncryptRecordings([]string{"--db", db})
	names, _ := filesOf(t, dir)
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	copies, _ := filepath.Glob(filepath.Join(dir, "plain*.cast"))
	if again := runTranscript([]string{"--file", copies[0], "--db", db, "--out", filepath.Join(t.TempDir(), "t")}); again != 0 {
		t.Errorf("encrypt-recordings with the wrong key gives %d, deleted the plain file, and the right key does not open the new one: %s", code, names)
	}
	t.Setenv("SLIPRAIL_NEW_VAULT_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	st, _ = store.Open(db)
	defer st.Close()
	if _, err := broker.RotateMasterKey(context.Background(), st, nil, key, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Errorf("and the vault key can never be changed again: %v", err)
	}
}

// A backup as in docs/operations.md: the recordings, the database, and the recordings again. A recording is encrypted in between.
func TestBackupWhileARecordingIsEncrypted(t *testing.T) {
	key := make([]byte, 32)
	db, dir := recordedSessions(t, key)
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	backup, copied := filepath.Join(t.TempDir(), "backup.db"), filepath.Join(t.TempDir(), "recordings")
	copyRecordings := func() {
		t.Helper()
		if out, err := exec.Command("cp", "-R", dir+"/.", copied).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	if err := os.Mkdir(copied, 0o700); err != nil {
		t.Fatal(err)
	}
	copyRecordings()
	if code := runBackup([]string{"--db", db, "--out", backup}); code != 0 {
		t.Fatal(code)
	}
	if code := runEncryptRecordings([]string{"--db", db}); code != 0 {
		t.Fatal(code)
	}
	copyRecordings()
	if code := runRestoreCheck([]string{"--db", backup, "--recordings-dir", copied, "--require-vault-key"}); code != 0 {
		t.Error("a backup that was taken as documented cannot be restored: the recording is encrypted, and its key is only in the live database")
	}
}
