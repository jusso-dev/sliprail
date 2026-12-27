package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	_ "time/tzdata" // the server image and minimal hosts may not ship time zone data

	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database connection pool and schema migrations.
type Store struct {
	db      *sql.DB
	readers *sql.DB // see Reader

	integrity *integrity
}

// Open opens (and migrates) a SQLite database at the given path.
// Use ":memory:" for ephemeral test databases.
func Open(path string) (*Store, error) {
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if lfi, statErr := os.Lstat(path); statErr == nil {
			if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
				return nil, fmt.Errorf("database path must be a regular local file (refused symlink or directory): %s", path)
			}
		}
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create database directory: %w", err)
			}
		}
	}

	dsn := path
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared"
	}
	// A transaction that reads first and then writes fails at once if another process, such as "sliprail recover-admin",
	// has written in between. If it says at the start that it will write, it waits for its turn.
	if strings.Contains(dsn, "?") {
		dsn += "&_txlock=immediate"
	} else {
		dsn += "?_txlock=immediate"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}

	// SQLite works best with a single writer connection in-process to prevent SQLITE_BUSY
	// during serialised hash-chained audit writes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		// While others read, the write-ahead log grows, and SQLite never makes the file smaller by itself.
		"PRAGMA journal_size_limit = 33554432;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply sqlite pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db, integrity: &integrity{}}
	if err := s.Migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if lfi, statErr := os.Lstat(path); statErr == nil && lfi.Mode()&os.ModeSymlink == 0 {
			_ = os.Chmod(path, 0o600)
		}
		// Tighten WAL and SHM sidecar permissions when present (ignoring symlinks) so uncommitted pages are not world-readable.
		for _, suffix := range []string{"-wal", "-shm"} {
			if lfi, statErr := os.Lstat(path + suffix); statErr == nil && lfi.Mode()&os.ModeSymlink == 0 {
				_ = os.Chmod(path+suffix, 0o600)
			}
		}
		if s.readers, err = openReaders(path); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

// maxReaders is how many long queries can run beside each other.
const maxReaders = 4

// openReaders opens connections that can only read. With a write-ahead log, SQLite lets them read while the one connection of DB writes.
func openReaders(path string) (*sql.DB, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	readers, err := sql.Open("sqlite", sqliteFileURI(absPath, "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"))
	if err != nil {
		return nil, fmt.Errorf("open readonly database: %w", err)
	}
	readers.SetMaxOpenConns(maxReaders)
	readers.SetMaxIdleConns(maxReaders)
	if err := readers.Ping(); err != nil { // better now than at the first check of the audit log
		_ = readers.Close()
		return nil, fmt.Errorf("open %s a second time, to read: %w", path, err)
	}
	return readers, nil
}

// Reader returns connections for queries that can take long, such as those over the whole audit log. DB has one connection for everything
// else, so a long query there stops every session until it ends. They see all that has been committed, but nothing of an open transaction.
func (s *Store) Reader() *sql.DB {
	if s.readers == nil { // a database in memory, or one that is only read anyway
		return s.db
	}
	return s.readers
}

// DB exposes the underlying sql.DB for repository queries and transactions.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Close closes the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.readers != nil {
		_ = s.readers.Close()
	}
	return s.db.Close()
}

func sqliteFileURI(absPath, query string) string {
	escaped := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(filepath.ToSlash(absPath))
	return fmt.Sprintf("file:%s?%s", escaped, query)
}

// OpenReadOnly opens a live SQLite database (including active WAL sidecars) in read-only mode
// without running migrations or mutating data.
func OpenReadOnly(path string) (*Store, error) {
	st, err := OpenForBackup(path)
	if err != nil {
		return nil, err
	}
	if _, err := st.db.Exec("PRAGMA query_only = ON;"); err != nil {
		_ = st.db.Close()
		return nil, fmt.Errorf("set readonly query_only: %w", err)
	}
	return st, nil
}

// OpenAsItIs opens the database of a server that may be running, and may be of an earlier version, to add something to it. Unlike Open,
// it neither creates the database nor changes its tables.
func OpenAsItIs(path string) (*Store, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat database: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("database path must be a regular file: %s", path)
	}
	db, err := sql.Open("sqlite", sqliteFileURI(path, "mode=rw&_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"))
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	return &Store{db: db, integrity: &integrity{}}, nil
}

// OpenForBackup is OpenReadOnly for BackupTo. The database itself cannot be changed either, but SQLite's query_only
// setting would also stop it from writing the copy.
func OpenForBackup(path string) (*Store, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("database path is required")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat database: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("database path must be a regular file: %s", absPath)
	}
	dsn := sqliteFileURI(absPath, "mode=ro")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open readonly database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set readonly busy_timeout: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping readonly database: %w", err)
	}
	return &Store{db: db, integrity: &integrity{}}, nil
}

// OpenSnapshotReadOnly opens a standalone SQLite backup snapshot in immutable read-only mode
// without running migrations or creating WAL sidecar files.
func OpenSnapshotReadOnly(path string) (*Store, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("snapshot database path is required")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve snapshot path: %w", err)
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat snapshot database: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("snapshot database path must be a regular file: %s", absPath)
	}
	dsn := sqliteFileURI(absPath, "mode=ro&immutable=1")
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open readonly snapshot: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping readonly snapshot: %w", err)
	}
	return &Store{db: db, integrity: &integrity{}}, nil
}

// BackupTo creates a transactionally consistent online SQLite snapshot using VACUUM INTO.
// The destination file must not already exist.
func (s *Store) BackupTo(ctx context.Context, destPath string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("database store is not open")
	}
	destPath = strings.TrimSpace(destPath)
	if destPath == "" || destPath == ":memory:" || strings.HasPrefix(strings.ToLower(destPath), "file:") {
		return fmt.Errorf("backup destination must be a local filesystem path")
	}
	if _, err := os.Lstat(destPath); err == nil {
		return fmt.Errorf("backup destination already exists: %s", destPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat backup destination: %w", err)
	}
	dir := filepath.Dir(destPath)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create backup directory: %w", err)
		}
	}
	// Stage VACUUM INTO inside a private 0700 temp directory so vault ciphertexts and audit logs
	// are never transiently world-readable, then atomically rename into place with 0600 permissions.
	stageDir, err := os.MkdirTemp(dir, ".sliprail-backup-*")
	if err != nil {
		return fmt.Errorf("create private backup staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)
	_ = os.Chmod(stageDir, 0o700)

	stagedPath := filepath.Join(stageDir, "backup.db")
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, stagedPath); err != nil {
		return fmt.Errorf("sqlite VACUUM INTO backup: %w", err)
	}
	if err := os.Chmod(stagedPath, 0o600); err != nil {
		return fmt.Errorf("chmod backup file: %w", err)
	}
	if _, err := os.Lstat(destPath); err == nil {
		return fmt.Errorf("backup destination already exists: %s", destPath)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat backup destination: %w", err)
	}
	if err := os.Rename(stagedPath, destPath); err != nil {
		return fmt.Errorf("publish backup snapshot: %w", err)
	}
	return nil
}

// NowUTC returns the current UTC timestamp formatted in RFC3339Nano for canonical storage.
func NowUTC() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond)
}

// ReportZone is the time zone used for dates in reports, charts, and the console. The server sets it from
// SLIPRAIL_TIME_ZONE before it starts. Timestamps are always stored in UTC.
var ReportZone = loadReportZone()

func loadReportZone() *time.Location {
	loc, err := time.LoadLocation("Australia/Sydney")
	if err != nil {
		panic("embedded time zone data is missing Australia/Sydney: " + err.Error())
	}
	return loc
}

// ParseDay reads a date such as 2026-12-26 as a day in ReportZone, and returns its first or last moment in UTC.
// Days are not always 24 hours long, because of daylight saving.
func ParseDay(raw string, end bool) (time.Time, bool) {
	day, err := time.ParseInLocation("2006-01-02", raw, ReportZone)
	if err != nil {
		return time.Time{}, false
	}
	if end {
		day = day.AddDate(0, 0, 1).Add(-time.Millisecond) // stored times have millisecond precision
	}
	return day.UTC(), true
}

// FormatTime formats a time.Time in canonical UTC RFC3339 format with millisecond precision.
func FormatTime(t time.Time) string {
	return t.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")
}

// ParseTime parses a canonical UTC timestamp stored in SQLite.
func ParseTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse("2006-01-02T15:04:05.000Z", raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
