package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestRunVerifyAuditCLI(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cli-test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	logger := audit.NewLogger(st, nil)
	if _, err := logger.Record(context.Background(), audit.Entry{
		Action:     "target.created",
		ActorEmail: "carol@acme.demo",
		TargetName: "db-syd-01",
	}); err != nil {
		t.Fatalf("record event: %v", err)
	}
	events, err := logger.Query(context.Background(), audit.QueryFilter{Limit: 10}, true)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	st.Close()

	// Verify DB succeeds.
	if code := runVerifyAudit([]string{"--db", dbPath, "--json"}); code != 0 {
		t.Fatalf("expected exit 0 for valid DB, got %d", code)
	}

	// Verify exported JSONL file succeeds.
	jsonlPath := filepath.Join(dir, "audit.jsonl")
	var buf bytes.Buffer
	if err := audit.ExportJSONL(&buf, events); err != nil {
		t.Fatalf("export jsonl: %v", err)
	}
	if err := os.WriteFile(jsonlPath, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write jsonl: %v", err)
	}
	if code := runVerifyAudit([]string{"--file", jsonlPath}); code != 0 {
		t.Fatalf("expected exit 0 for valid JSONL file, got %d", code)
	}

	// Tamper with JSONL file and expect exit 1.
	tampered := bytes.Replace(buf.Bytes(), []byte("db-syd-01"), []byte("db-syd-99"), 1)
	if err := os.WriteFile(jsonlPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered jsonl: %v", err)
	}
	if code := runVerifyAudit([]string{"--file", jsonlPath}); code != 1 {
		t.Fatalf("expected exit 1 for tampered JSONL file, got %d", code)
	}
}

func TestRunBackupCLIOnlineWALAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live-wal.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open live db: %v", err)
	}
	defer st.Close()

	logger := audit.NewLogger(st, nil)
	for i := 0; i < 3; i++ {
		if _, err := logger.Record(context.Background(), audit.Entry{
			Action:     "target.created",
			ActorEmail: "carol.admin@acme.demo",
			TargetName: "syd-prod-01",
		}); err != nil {
			t.Fatalf("record event %d: %v", i, err)
		}
	}

	backupPath := filepath.Join(dir, "backups", "sliprail-snapshot.db")

	// 1. Run hot backup while the source WAL store is still open.
	if code := runBackup([]string{"--db", dbPath, "--out", backupPath, "--json"}); code != 0 {
		t.Fatalf("expected exit 0 for online hot backup, got %d", code)
	}

	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on backup, got %o", info.Mode().Perm())
	}
	// Ensure verification opened snapshot read-only without spawning WAL sidecars.
	if _, err := os.Stat(backupPath + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("expected no -wal sidecar alongside standalone backup snapshot")
	}

	// Verify backup contains all 3 events and passes standalone verify-audit.
	if code := runVerifyAudit([]string{"--db", backupPath}); code != 0 {
		t.Fatalf("expected verify-audit to pass on backup snapshot, got %d", code)
	}

	// 2. Without --overwrite, running backup to the same path must refuse cleanly.
	if code := runBackup([]string{"--db", dbPath, "--out", backupPath}); code != 1 {
		t.Fatalf("expected exit 1 when backup file already exists without --overwrite, got %d", code)
	}

	// 3. Record another event and run with --overwrite.
	if _, err := logger.Record(context.Background(), audit.Entry{
		Action:     "session.started",
		ActorEmail: "alice.operator@acme.demo",
		TargetName: "syd-prod-01",
	}); err != nil {
		t.Fatalf("record 4th event: %v", err)
	}
	if code := runBackup([]string{"--db", dbPath, "--out", backupPath, "--overwrite"}); code != 0 {
		t.Fatalf("expected exit 0 with --overwrite, got %d", code)
	}
	snapSt, err := store.OpenSnapshotReadOnly(backupPath)
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	res, err := audit.NewLogger(snapSt, nil).VerifyChain(context.Background())
	_ = snapSt.Close()
	if err != nil || !res.Valid || res.TotalEvents != 6 { // with one for the first backup, and one for the refused one
		t.Fatalf("expected 6 valid events in overwritten backup, got err=%v res=%+v", err, res)
	}

	// 4. Tamper with the source DB audit log: backup must fail verification and discard the corrupt output.
	if _, err := st.DB().Exec(`UPDATE audit_events SET target_name = 'tampered-host' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper source audit_events: %v", err)
	}
	corruptOut := filepath.Join(dir, "backups", "should-not-exist.db")
	if code := runBackup([]string{"--db", dbPath, "--out", corruptOut}); code != 1 {
		t.Fatalf("expected exit 1 for backup of tampered database, got %d", code)
	}
	if _, err := os.Stat(corruptOut); !os.IsNotExist(err) {
		t.Fatalf("expected failed backup to discard output file")
	}
}

func TestRunPruneRecordingsCLISafeguardAndDryRun(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "prune-cli.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	st.Close()

	// Reject <7 days without --force.
	if code := runPruneRecordings([]string{"--db", dbPath, "--older-than-days", "3"}); code != 1 {
		t.Fatalf("expected exit 1 for <7 days without --force, got %d", code)
	}
	// Dry-run succeeds with exit 0.
	if code := runPruneRecordings([]string{"--db", dbPath, "--older-than-days", "90", "--dry-run", "--json"}); code != 0 {
		t.Fatalf("expected exit 0 for prune-recordings dry-run, got %d", code)
	}
}

func TestRotateVaultKeyAndPruneRecordingsPreserveAuditHMAC(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hmac-maint.db")
	recDir := filepath.Join(dir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	hmacKey := bytes.Repeat([]byte{0x33}, 32)
	hmacB64 := base64.StdEncoding.EncodeToString(hmacKey)

	t.Setenv("SLIPRAIL_OLD_VAULT_KEY", base64.StdEncoding.EncodeToString(oldKey))
	t.Setenv("SLIPRAIL_NEW_VAULT_KEY", base64.StdEncoding.EncodeToString(newKey))
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", hmacB64)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	cipher, err := vault.NewCipher(oldKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, hmacKey)
	credBroker := broker.NewBroker(st, cipher, auditLog, nil, nil)
	ctx := context.Background()
	if _, err := credBroker.Create(ctx, broker.ActorContext{Email: "admin@acme.au", Role: "admin", ClientIP: "127.0.0.1"}, broker.CreateInput{
		Name:     "test-cred",
		Kind:     broker.KindSSHPassword,
		Provider: broker.ProviderLocal,
		Username: "ops",
		Password: "super-secret-password",
	}); err != nil {
		t.Fatalf("create credential: %v", err)
	}

	// Seed an expired closed session inside recDir AND a tampered row pointing outside recDir.
	oldCast := filepath.Join(recDir, "expired.cast")
	if err := os.WriteFile(oldCast, []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("write old cast: %v", err)
	}
	outsideFile := filepath.Join(dir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	oldTS := store.FormatTime(store.NowUTC().Add(-120 * 24 * time.Hour))
	if _, err := st.DB().Exec(`
		INSERT INTO targets (id, name, protocol, hostname, port, environment, eam_tier, network_path, max_duration_minutes, require_approval, enabled, created_at, updated_at)
		VALUES ('t1', 'syd-01', 'ssh', '127.0.0.1', 22, 'production', 1, 'direct', 60, 1, 1, ?, ?)
	`, oldTS, oldTS); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at)
		VALUES ('u1', 'alice@acme.au', 'Alice', 'operator', 'local', ?, ?)
	`, oldTS, oldTS); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := st.DB().Exec(`
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at)
		VALUES ('g1', 't1', 'u1', 'alice@acme.au', 15, 'test', 'expired', ?)
	`, oldTS); err != nil {
		t.Fatalf("insert grant: %v", err)
	}
	for _, row := range []struct {
		id, path string
	}{
		{"s-ok", oldCast},
		{"s-bad", outsideFile},
	} {
		if _, err := st.DB().Exec(`
			INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, recording_path, recording_sha256, recording_bytes, started_at, ended_at, expires_at)
			VALUES (?, 'g1', 't1', 'syd-01', 'ssh', 'u1', 'alice@acme.au', 'ended', ?, 'digest', 14, ?, ?, ?)
		`, row.id, row.path, oldTS, oldTS, oldTS); err != nil {
			t.Fatalf("insert session %s: %v", row.id, err)
		}
	}
	st.Close()

	// 1. Rotate vault master key: audit event must be HMAC-signed with SLIPRAIL_AUDIT_HMAC_KEY.
	if code := runRotateVaultKey([]string{"--db", dbPath}); code != 0 {
		t.Fatalf("expected exit 0 from rotate-vault-key, got %d", code)
	}
	// 2. Prune recordings: deletes oldCast, refuses outsideFile, signs both audit events with HMAC.
	if code := runPruneRecordings([]string{"--db", dbPath, "--recordings-dir", recDir, "--older-than-days", "90", "--json"}); code != 0 {
		t.Fatalf("expected exit 0 from prune-recordings, got %d", code)
	}
	if _, err := os.Stat(oldCast); !os.IsNotExist(err) {
		t.Fatalf("expected expired.cast to be pruned")
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("expected outsideFile to be protected from prune: %v", err)
	}
	// 3. Strict HMAC verify-audit MUST pass across the entire chain including CLI-written events!
	if code := runVerifyAudit([]string{"--db", dbPath}); code != 0 {
		t.Fatalf("expected verify-audit with SLIPRAIL_AUDIT_HMAC_KEY to pass after rotate-vault-key and prune-recordings, got %d", code)
	}
	stVerify, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("open verify db: %v", err)
	}
	defer stVerify.Close()
	ver, err := audit.NewLogger(stVerify, hmacKey).VerifyChain(ctx)
	if err != nil || !ver.Valid || !ver.HMACChecked || ver.TotalEvents < 4 {
		t.Fatalf("expected valid HMAC-verified chain (>=4 events), got err=%v ver=%+v", err, ver)
	}
}

func TestCLISecurityReadOnlyVerifyAuditSymlinkRefusalAndRedirectBlocking(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ro-forensic.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	logger := audit.NewLogger(st, nil)
	if _, err := logger.Record(context.Background(), audit.Entry{
		Action:     "target.created",
		ActorEmail: "carol@acme.demo",
		TargetName: "syd-ro-01",
	}); err != nil {
		t.Fatalf("record event: %v", err)
	}
	backupPath := filepath.Join(dir, "snapshot.db")
	if err := st.BackupTo(context.Background(), backupPath); err != nil {
		t.Fatalf("backup snapshot: %v", err)
	}
	st.Close()

	// 1. Make snapshot strictly read-only (0400): runVerifyAudit must open read-only and succeed without WAL sidecars.
	if err := os.Chmod(backupPath, 0o400); err != nil {
		t.Fatalf("chmod 0400: %v", err)
	}
	defer os.Chmod(backupPath, 0o600)
	if code := runVerifyAudit([]string{"--db", backupPath}); code != 0 {
		t.Fatalf("expected runVerifyAudit exit 0 on 0400 read-only snapshot, got %d", code)
	}
	if _, err := os.Stat(backupPath + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("runVerifyAudit should not create -wal sidecar on forensic snapshot")
	}

	// 2. Pre-planted symlink destination must be refused by writePrivateOutputFile, runBackup (--overwrite),
	//    runTranscript (--out), loadCLISession, and runVerifyCheckpoint (--checkpoint).
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO-NOT-CLOBBER"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symlinkDst := filepath.Join(dir, "out-link")
	if err := os.Symlink(victim, symlinkDst); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := writePrivateOutputFile(symlinkDst, []byte("pwned")); err == nil {
		t.Fatalf("writePrivateOutputFile must refuse symlink destination")
	}
	if _, _, err := loadCLISession(symlinkDst); err == nil {
		t.Fatalf("loadCLISession must refuse symlink session file")
	}
	if code := runBackup([]string{"--db", dbPath, "--out", symlinkDst, "--overwrite"}); code != 1 {
		t.Fatalf("runBackup --overwrite must refuse symlink destination, got exit %d", code)
	}

	// Symlinked directory alias resolving to the same source database file must also be rejected (exit 2).
	aliasDir := filepath.Join(dir, "dir-alias")
	if err := os.Symlink(dir, aliasDir); err != nil {
		t.Fatalf("create directory alias symlink: %v", err)
	}
	aliasSameDB := filepath.Join(aliasDir, filepath.Base(dbPath))
	if code := runBackup([]string{"--db", dbPath, "--out", aliasSameDB, "--overwrite"}); code != 2 {
		t.Fatalf("runBackup must refuse writing over source database via symlinked directory alias, got exit %d", code)
	}

	castFile := filepath.Join(dir, "sample.cast")
	if err := os.WriteFile(castFile, []byte("{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1766610000}\n[0.1,\"o\",\"hello\\r\\n\"]\n"), 0o600); err != nil {
		t.Fatalf("write cast: %v", err)
	}
	if code := runTranscript([]string{"--file", castFile, "--out", symlinkDst}); code != 1 {
		t.Fatalf("runTranscript --out must refuse symlink destination, got exit %d", code)
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "DO-NOT-CLOBBER" {
		t.Fatalf("victim file was overwritten through symlink: %q", string(raw))
	}

	// Legitimate transcript --out writes strictly 0600 regular file.
	goodOut := filepath.Join(dir, "clean-transcript.txt")
	if code := runTranscript([]string{"--file", castFile, "--out", goodOut}); code != 0 {
		t.Fatalf("expected runTranscript exit 0, got %d", code)
	}
	if fi, err := os.Stat(goodOut); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on transcript output, got err=%v perm=%o", err, fi.Mode().Perm())
	}

	if code := runVerifyCheckpoint([]string{"--checkpoint", symlinkDst, "--db", backupPath}); code != 1 {
		t.Fatalf("runVerifyCheckpoint must refuse symlink checkpoint file, got exit %d", code)
	}

	// 3. CLI HTTP client must refuse 302 redirects so session cookies are never forwarded to redirect targets.
	trapHit := false
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		trapHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer trap.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL+"/steal", http.StatusFound)
	}))
	defer redir.Close()
	status, _, _, err := cliDoRaw(redir.URL, "sliprail_session=secret-cookie", http.MethodGet, "/api/v1/targets", 1024)
	if err == nil || status != http.StatusFound || trapHit {
		t.Fatalf("expected CLI client to refuse 302 redirect without contacting trap: status=%d err=%v trapHit=%v", status, err, trapHit)
	}

	// 4. Maintenance subcommands must reject nonexistent --db paths without creating phantom empty databases,
	//    and file-reading subcommands must reject symlink inputs.
	missingDB := filepath.Join(dir, "typo-missing.db")
	if code := runBackup([]string{"--db", missingDB, "--out", filepath.Join(dir, "out.db")}); code != 1 {
		t.Fatalf("expected runBackup exit 1 on missing --db, got %d", code)
	}
	if code := runPruneRecordings([]string{"--db", missingDB, "--dry-run"}); code != 1 {
		t.Fatalf("expected runPruneRecordings exit 1 on missing --db, got %d", code)
	}
	t.Setenv("SLIPRAIL_OLD_VAULT_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32)))
	t.Setenv("SLIPRAIL_NEW_VAULT_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32)))
	if code := runRotateVaultKey([]string{"--db", missingDB}); code != 1 {
		t.Fatalf("expected runRotateVaultKey exit 1 on missing --db, got %d", code)
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("maintenance commands must not create phantom DB file at missing path %s", missingDB)
	}
	if code := runBackup([]string{"--db", dbPath, "--out", dir, "--overwrite"}); code != 1 {
		t.Fatalf("expected runBackup exit 1 when --out is a directory, got %d", code)
	}
	if code := runVerifyAudit([]string{"--file", symlinkDst}); code != 1 {
		t.Fatalf("expected runVerifyAudit --file to refuse symlink input, got %d", code)
	}
	if code := runTranscript([]string{"--file", symlinkDst}); code != 1 {
		t.Fatalf("expected runTranscript --file to refuse symlink input, got %d", code)
	}
}
