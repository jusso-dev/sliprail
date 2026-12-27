package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// SQLite cuts the name off at the question mark, so the readers would look for another file.
func TestOpenSaysWhenTheReadersCannotOpenTheFile(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a?b.db"))
	if err != nil {
		return
	}
	defer s.Close()
	var n int
	if err := s.Reader().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Errorf("Open worked, but nothing can be read: %v", err)
	}
}

func TestACheckThatCouldNotFinishIsNotKept(t *testing.T) {
	s, _ := openTestFile(t)
	s.integrity.known, s.integrity.err, s.integrity.at = true, context.DeadlineExceeded, time.Now().Add(-2*time.Minute)
	if known, err := s.Integrity(context.Background(), 15*time.Minute); !known || err != nil {
		t.Errorf("known %v, %v", known, err)
	}
	s.integrity.err, s.integrity.at = ErrDamaged, time.Now().Add(-2*time.Minute)
	if known, err := s.Integrity(context.Background(), 15*time.Minute); !known || err == nil {
		t.Errorf("damage was forgotten: known %v, %v", known, err)
	}
}

// While someone reads, SQLite cannot use the write-ahead log again from its start. It must become small again afterwards.
func TestWriteAheadLogShrinksAfterALongQuery(t *testing.T) {
	s, path := openTestFile(t)
	write := func(n, size int) {
		for i := range n {
			if _, err := s.DB().Exec(`INSERT INTO system_settings (key, value_json, updated_at) VALUES ('test', ?, '') ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json`, strings.Repeat(string(rune('a'+i%26)), size)); err != nil {
				t.Fatal(err)
			}
		}
	}
	size := func() int64 {
		info, err := os.Stat(path + "-wal")
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	rows, err := s.Reader().Query(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 100000000) SELECT i FROM n, schema_migrations`)
	if err != nil || !rows.Next() {
		t.Fatalf("read: %v", err)
	}
	write(60, 1<<20)
	if size() < 50<<20 {
		t.Fatalf("the log has only %d bytes", size())
	}
	rows.Close()
	write(10, 1<<20)
	if size() > 33<<20 {
		t.Errorf("the log still has %d bytes", size())
	}
}

func TestLeastSpace(t *testing.T) {
	dir := t.TempDir()
	if where, free, known := LeastSpace(filepath.Join(dir, "missing"), dir); !known || where != dir || free <= 0 {
		t.Errorf("%q, %d, %v", where, free, known)
	}
	if _, _, known := LeastSpace(); known {
		t.Error("no folder has no space")
	}
}
