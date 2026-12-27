package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAndMigrateIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sliprail.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if err := st.Ping(context.Background()); err != nil {
		t.Fatalf("ping store: %v", err)
	}

	// Re-running migrations should be idempotent.
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("re-migrate store: %v", err)
	}

	expectedTables := []string{
		"users", "auth_sessions", "credentials", "targets",
		"access_requests", "pam_sessions", "session_commands", "audit_events",
	}
	for _, tbl := range expectedTables {
		var name string
		err := st.DB().QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %s to exist: %v", tbl, err)
		}
	}
}

func TestStorePermissionsAndSpecialCharURIPaths(t *testing.T) {
	specialDir := filepath.Join(t.TempDir(), "backup#2026%audit")
	dbPath := filepath.Join(specialDir, "sliprail#v1.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open special-char store: %v", err)
	}

	info, err := os.Stat(dbPath)
	if err != nil {
		st.Close()
		t.Fatalf("stat db file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		st.Close()
		t.Fatalf("expected SQLite file mode 0600, got %04o", perm)
	}

	// OpenReadOnly and BackupTo + OpenSnapshotReadOnly must handle # and % in paths safely.
	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		st.Close()
		t.Fatalf("OpenReadOnly on special-char path failed: %v", err)
	}
	if err := ro.Ping(context.Background()); err != nil {
		ro.Close()
		st.Close()
		t.Fatalf("ping OpenReadOnly: %v", err)
	}
	ro.Close()

	snapPath := filepath.Join(specialDir, "snap#01%ok.db")
	if err := st.BackupTo(context.Background(), snapPath); err != nil {
		st.Close()
		t.Fatalf("BackupTo special-char path: %v", err)
	}
	st.Close()

	snap, err := OpenSnapshotReadOnly(snapPath)
	if err != nil {
		t.Fatalf("OpenSnapshotReadOnly on special-char path failed: %v", err)
	}
	if err := snap.Ping(context.Background()); err != nil {
		snap.Close()
		t.Fatalf("ping snapshot: %v", err)
	}
	snap.Close()

	// BackupTo must refuse a dangling symlink destination, and OpenReadOnly/OpenSnapshotReadOnly must reject directories.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	danglingLink := filepath.Join(specialDir, "dangling-backup.db")
	if err := os.Symlink(filepath.Join(specialDir, "nonexistent-target.db"), danglingLink); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	if err := st2.BackupTo(context.Background(), danglingLink); err == nil {
		t.Fatalf("expected BackupTo to refuse dangling symlink destination")
	}
	if err := st2.BackupTo(context.Background(), "file:"+filepath.Join(specialDir, "uri-bypass.db")); err == nil {
		t.Fatalf("expected BackupTo to refuse file: URI destination")
	}
	if _, err := OpenReadOnly(""); err == nil {
		t.Fatalf("expected OpenReadOnly to reject empty path")
	}
	if _, err := OpenReadOnly(specialDir); err == nil {
		t.Fatalf("expected OpenReadOnly to reject directory path")
	}
	if _, err := OpenSnapshotReadOnly(specialDir); err == nil {
		t.Fatalf("expected OpenSnapshotReadOnly to reject directory path")
	}

	// Open, OpenReadOnly, and OpenSnapshotReadOnly must all refuse symlinked SQLite paths!
	symDB := filepath.Join(specialDir, "symlink-live.db")
	if err := os.Symlink(dbPath, symDB); err != nil {
		t.Fatalf("create symlink db: %v", err)
	}
	if _, err := Open(symDB); err == nil {
		t.Fatalf("expected Open to refuse symlinked database file")
	}
	if _, err := OpenReadOnly(symDB); err == nil {
		t.Fatalf("expected OpenReadOnly to refuse symlinked database file")
	}
	if _, err := OpenSnapshotReadOnly(symDB); err == nil {
		t.Fatalf("expected OpenSnapshotReadOnly to refuse symlinked database file")
	}
}

// Someone goes back to an earlier version of Sliprail without restoring the backup from before the upgrade.
func TestADatabaseFromANewerVersionIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sliprail.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, 'from the future', '')`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err := Open(path); !errors.Is(err, ErrNewerDatabase) {
		if err == nil {
			st.Close()
		}
		t.Errorf("got %v", err)
	}
}
