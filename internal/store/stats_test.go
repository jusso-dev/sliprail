package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreStatsReportsSchemaSizesAndTableCounts(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stats-test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Insert one user row so table counts are verified live.
	_, err = st.DB().Exec(`INSERT INTO users (id, email, display_name, role, auth_provider, enabled, created_at, updated_at) VALUES ('u1', 'a@acme.au', 'Alice', 'admin', 'local', 1, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')`)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}

	ro, err := OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()

	stats, err := ro.Stats(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if !stats.IntegrityOK {
		t.Fatalf("expected quick_check integrity_ok=true, got %+v", stats)
	}
	if stats.SchemaVersion != 24 {
		t.Fatalf("expected schema_version == 24, got %d", stats.SchemaVersion)
	}
	if stats.DBBytes <= 0 || stats.PageSize <= 0 || stats.PageCount <= 0 {
		t.Fatalf("expected positive DB size/page metrics, got %+v", stats)
	}
	if stats.TableCounts["users"] != 1 {
		t.Fatalf("expected users table count 1, got %d", stats.TableCounts["users"])
	}
	for _, tbl := range []string{"audit_events", "request_approvals", "ssh_ca_keys", "ssh_ca_revocations", "system_settings"} {
		if _, ok := stats.TableCounts[tbl]; !ok {
			t.Fatalf("expected %s present in TableCounts", tbl)
		}
	}

	// Symlinked path passed to Stats must not be followed when measuring DBBytes.
	symDB := filepath.Join(t.TempDir(), "link-stats.db")
	if err := os.Symlink(dbPath, symDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	symStats, err := ro.Stats(context.Background(), symDB)
	if err != nil {
		t.Fatalf("Stats with symlink path: %v", err)
	}
	if symStats.DBBytes != 0 {
		t.Fatalf("expected Stats not to follow symlink for DBBytes, got %d", symStats.DBBytes)
	}

	// Stats must fail closed when called against a closed database handle rather than returning zeroed metrics.
	_ = ro.Close()
	if _, err := ro.Stats(context.Background(), dbPath); err == nil {
		t.Fatalf("expected Stats on closed Store to return an error")
	}
}
