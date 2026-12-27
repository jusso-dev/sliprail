package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/store"
)

// The server checks find out from the audit log when the last backup was.
func TestBackupsAreInTheAuditLog(t *testing.T) {
	ctx := context.Background()
	db, _ := recordedSessions(t, make([]byte, 32))
	logged := func(action string, hmacKey []byte) int {
		t.Helper()
		st, err := store.OpenReadOnly(db)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		ledger := audit.NewLogger(st, hmacKey)
		if res, err := ledger.VerifyChain(ctx); err != nil || !res.Valid {
			t.Fatalf("the audit log is not intact any more: %+v, %v", res, err)
		}
		events, err := ledger.Query(ctx, audit.QueryFilter{Action: action, Limit: 50}, true)
		if err != nil {
			t.Fatal(err)
		}
		return len(events)
	}

	if code, _, stderr := backUp(t, db, filepath.Join(t.TempDir(), "backup")); code != 0 || stderr != "" {
		t.Fatalf("exit code %d, %s", code, stderr)
	}
	if _, stderr := captureBoth(t, func() { runBackup([]string{"--db", db, "--out", filepath.Join(t.TempDir(), "one.db")}) }); stderr != "" {
		t.Fatal(stderr)
	}
	if n := logged(compliance.BackupFinished, nil); n != 2 {
		t.Errorf("%d of 2 backups are in the audit log", n)
	}

	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := backUp(t, db, filepath.Join(file, "backup")); code == 0 {
		t.Fatal("a backup into a file worked")
	}
	if n := logged(compliance.BackupFailed, nil); n != 1 {
		t.Errorf("%d of 1 failures are in the audit log", n)
	}

	// Without the key of a signed audit log, an event would break its chain. The backup itself is fine.
	key := []byte(strings.Repeat("k", 32))
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.NewLogger(st, key).PrepareSigning(ctx); err != nil {
		t.Fatal(err)
	}
	st.Close()
	code, _, stderr := backUp(t, db, filepath.Join(t.TempDir(), "backup"))
	if code != 0 || !strings.Contains(stderr, "the audit log has no entry for this backup") {
		t.Errorf("exit code %d, %s", code, stderr)
	}
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(key))
	if code, _, stderr := backUp(t, db, filepath.Join(t.TempDir(), "backup")); code != 0 || stderr != "" {
		t.Errorf("exit code %d, %s", code, stderr)
	}
	if n := logged(compliance.BackupFinished, key); n != 3 {
		t.Errorf("%d of 3 backups are in the audit log", n)
	}
}

// The nightly backup can already be of the next version while the server still runs the old one. It must not change the tables.
func TestBackupDoesNotUpdateTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	if _, err := store.OpenAsItIs(path); err == nil {
		t.Error("it made a database")
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`ALTER TABLE targets RENAME TO targets_of_an_earlier_version`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	logBackup(path, "copy", nil, nil)
	st, err = store.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var tables, events int
	if err := st.DB().QueryRow(`SELECT (SELECT COUNT(*) FROM sqlite_master WHERE name = 'targets'), (SELECT COUNT(*) FROM audit_events WHERE action = ?)`, compliance.BackupFinished).Scan(&tables, &events); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || events != 1 {
		t.Errorf("%d new tables, %d events", tables, events)
	}
}

// The disk with the recordings is not mounted. The database was copied, but nobody may take that for a complete backup.
func TestBackupWithProblemsIsNotLoggedAsFinished(t *testing.T) {
	db, recordings := recordedSessions(t, make([]byte, 32))
	entries, err := os.ReadDir(recordings)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(recordings, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, _ := backUp(t, db, filepath.Join(t.TempDir(), "backup")); code != 1 {
		t.Fatalf("exit code %d", code)
	}
	st, err := store.OpenReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	events, err := audit.NewLogger(st, nil).Query(context.Background(), audit.QueryFilter{Action: "backup.", Limit: 5}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != compliance.BackupFailed || !strings.Contains(events[0].Reason, "Is its disk mounted?") {
		t.Errorf("the exit code was 1, but the audit log has %+v", events)
	}
}
