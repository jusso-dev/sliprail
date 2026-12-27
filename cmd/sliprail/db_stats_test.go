package main

import (
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/store"
)

func TestDBStatsCLIInspectsLiveSQLiteReadOnly(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "dbstats-cli.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer st.Close()

	if code := runDBStats([]string{"--db", dbPath}); code != 0 {
		t.Fatalf("expected db-stats exit 0, got %d", code)
	}
	if code := runDBStats([]string{"--db", dbPath, "--json"}); code != 0 {
		t.Fatalf("expected db-stats --json exit 0, got %d", code)
	}
	if code := runDBStats([]string{"--db", filepath.Join(t.TempDir(), "missing.db")}); code != 1 {
		t.Fatalf("expected db-stats exit 1 on missing db, got %d", code)
	}
}
