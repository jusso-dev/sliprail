package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/store"
)

func TestSettingsFromAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sliprail.env")
	write := func(text string) error {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadEnvFile(path)
	}
	want := map[string]string{"SLP_PLAIN": "abc=", "SLP_SPACES": "Example Pty Ltd", "SLP_SINGLE": `^(CHG|INC)-[0-9]+$`, "SLP_DOUBLE": `a "b" $c \d`, "SLP_EMPTY": "", "SLP_SET": "from the shell", "SLP_HASH": "a#b", "SLP_TWICE": "the last one"}
	for name := range want {
		t.Setenv(name, "") // so that the test puts everything back
		os.Unsetenv(name)
	}
	t.Setenv("SLP_SET", want["SLP_SET"])
	if err := write("# a note\r\n; another\r\n\r\nSLP_PLAIN=abc=\r\n  SLP_SPACES=Example Pty Ltd  \nSLP_SINGLE='^(CHG|INC)-[0-9]+$'\nSLP_DOUBLE=\"a \\\"b\\\" \\$c \\\\d\"\nSLP_EMPTY=\nSLP_SET=from the file\nSLP_HASH=a#b\nSLP_TWICE=the first one\nSLP_SET=again\nSLP_TWICE='the last one'"); err != nil {
		t.Fatal(err)
	}
	for name, value := range want {
		if got := os.Getenv(name); got != value {
			t.Errorf("%s is %q, want %q", name, got, value)
		}
	}
	for _, text := range []string{"SLP_PLAIN=1\nhunter2", "export SLP_PLAIN=hunter2", "=hunter2", `SLP_NEW=hunter2\d`} {
		if err := write(text); err == nil || !strings.Contains(err.Error(), "line") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v", text, err)
		}
	}
	if err := loadEnvFile(path + ".missing"); err == nil {
		t.Error("a file that does not exist must be an error")
	}
}

// Someone installs a new version, and takes a backup with it while the old server still runs.
func TestBackupLeavesAnOlderDatabaseAsItIs(t *testing.T) {
	dir := t.TempDir()
	live, copied := filepath.Join(dir, "sliprail.db"), filepath.Join(dir, "backup.db")
	st, err := store.Open(live)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	version := func(s *store.Store) (n int) {
		t.Helper()
		if err := s.DB().QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	newest := version(st)
	if _, err := st.DB().Exec(`DELETE FROM schema_migrations WHERE version = ?; ALTER TABLE targets DROP COLUMN approvers; ALTER TABLE users DROP COLUMN idp_groups`, newest); err != nil {
		t.Fatal(err)
	}
	if code := runBackup([]string{"--db", live, "--out", copied}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got := version(st); got != newest-1 {
		t.Errorf("the backup moved the live database to version %d", got)
	}
	snapshot, err := store.OpenSnapshotReadOnly(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if got := version(snapshot); got != newest-1 {
		t.Errorf("the backup has version %d", got)
	}
}
