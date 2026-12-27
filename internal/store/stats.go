package store

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// DBStats captures read-only SQLite storage, WAL, schema migration, integrity, and table row telemetry.
type DBStats struct {
	DBPath        string         `json:"db_path"`
	SchemaVersion int            `json:"schema_version"`
	JournalMode   string         `json:"journal_mode"`
	IntegrityOK   bool           `json:"integrity_ok"`
	PageSize      int64          `json:"page_size"`
	PageCount     int64          `json:"page_count"`
	FreelistCount int64          `json:"freelist_count"`
	DBBytes       int64          `json:"db_bytes"`
	WALBytes      int64          `json:"wal_bytes"`
	SHMBytes      int64          `json:"shm_bytes"`
	TableCounts   map[string]int `json:"table_counts"`
}

var inspectedTables = []string{
	"users",
	"auth_sessions",
	"api_tokens",
	"targets",
	"credentials",
	"access_requests",
	"request_approvals",
	"pam_sessions",
	"session_commands",
	"session_notes",
	"command_policies",
	"ssh_ca_keys",
	"ssh_ca_revocations",
	"system_settings",
	"audit_events",
}

// Stats inspects SQLite storage usage, WAL sidecar size, schema version, quick_check integrity,
// and row counts across all core Sliprail tables without mutating the database. It reads the whole file.
func (s *Store) Stats(ctx context.Context, dbPath string) (DBStats, error) {
	st, err := s.Sizes(ctx, dbPath)
	if err != nil {
		return DBStats{}, err
	}
	st.TableCounts = make(map[string]int, len(inspectedTables))

	var qc string
	if err := s.Reader().QueryRowContext(ctx, `PRAGMA quick_check(1);`).Scan(&qc); err != nil {
		return DBStats{}, fmt.Errorf("run quick_check: %w", err)
	}
	st.IntegrityOK = strings.EqualFold(strings.TrimSpace(qc), "ok")

	for _, tbl := range inspectedTables {
		var cnt int
		// tbl comes strictly from the compile-time allowlist above.
		if err := s.Reader().QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(*) FROM %s", tbl)).Scan(&cnt); err != nil {
			return DBStats{}, fmt.Errorf("count rows in %s: %w", tbl, err)
		}
		st.TableCounts[tbl] = cnt
	}

	return st, nil
}

// Sizes returns the part of Stats that costs nothing: the version of the tables, and how much space the files take.
func (s *Store) Sizes(ctx context.Context, dbPath string) (DBStats, error) {
	if s == nil || s.db == nil {
		return DBStats{}, fmt.Errorf("database store is not open")
	}
	st := DBStats{
		DBPath: dbPath,
	}

	if err := s.Reader().QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&st.SchemaVersion); err != nil {
		return DBStats{}, fmt.Errorf("query schema version: %w", err)
	}
	if err := s.Reader().QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&st.JournalMode); err != nil {
		return DBStats{}, fmt.Errorf("query journal_mode: %w", err)
	}
	if err := s.Reader().QueryRowContext(ctx, `PRAGMA page_size;`).Scan(&st.PageSize); err != nil {
		return DBStats{}, fmt.Errorf("query page_size: %w", err)
	}
	if err := s.Reader().QueryRowContext(ctx, `PRAGMA page_count;`).Scan(&st.PageCount); err != nil {
		return DBStats{}, fmt.Errorf("query page_count: %w", err)
	}
	if err := s.Reader().QueryRowContext(ctx, `PRAGMA freelist_count;`).Scan(&st.FreelistCount); err != nil {
		return DBStats{}, fmt.Errorf("query freelist_count: %w", err)
	}

	cleanPath := strings.TrimSpace(dbPath)
	if cleanPath != "" && cleanPath != ":memory:" && !strings.HasPrefix(cleanPath, "file::memory:") {
		if info, err := os.Lstat(cleanPath); err == nil && info.Mode().IsRegular() {
			st.DBBytes = info.Size()
		}
		if info, err := os.Lstat(cleanPath + "-wal"); err == nil && info.Mode().IsRegular() {
			st.WALBytes = info.Size()
		}
		if info, err := os.Lstat(cleanPath + "-shm"); err == nil && info.Mode().IsRegular() {
			st.SHMBytes = info.Size()
		}
	} else {
		st.DBBytes = st.PageSize * st.PageCount
	}

	return st, nil
}
