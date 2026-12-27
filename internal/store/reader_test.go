package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openTestFile(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sliprail.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

// A long query must not stop everyone else, and must not be able to change anything.
func TestReaderDoesNotHoldUpWrites(t *testing.T) {
	s, _ := openTestFile(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	set := func(value string) error {
		_, err := s.DB().ExecContext(ctx, `INSERT INTO system_settings (key, value_json, updated_at) VALUES ('test', ?, '') ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json`, value)
		return err
	}
	if err := set("one"); err != nil {
		t.Fatal(err)
	}
	for range maxReaders { // all of them are in the middle of a query
		rows, err := s.Reader().QueryContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 1000000) SELECT i, value_json FROM n, system_settings WHERE key = 'test'`)
		if err != nil || !rows.Next() {
			t.Fatalf("read: %v", err)
		}
		defer rows.Close()
	}
	if err := set("two"); err != nil {
		t.Fatalf("a write had to wait for the queries: %v", err)
	}
}

func TestReaderSeesWhatIsCommittedAndCannotWrite(t *testing.T) {
	s, _ := openTestFile(t)
	for _, value := range []string{"one", "two"} {
		if _, err := s.DB().Exec(`INSERT INTO system_settings (key, value_json, updated_at) VALUES ('test', ?, '') ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json`, value); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := s.Reader().QueryRow(`SELECT value_json FROM system_settings WHERE key = 'test'`).Scan(&got); err != nil || got != value {
			t.Fatalf("got %q, want %q: %v", got, value, err)
		}
	}
	for _, query := range []string{`DELETE FROM system_settings`, `PRAGMA query_only = OFF; DELETE FROM system_settings`, `CREATE TABLE x (y)`} {
		if _, err := s.Reader().Exec(query); err == nil {
			t.Errorf("%q worked", query)
		}
	}
}

func TestReaderOfADatabaseInMemory(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Reader() != s.DB() {
		t.Error("another connection would see an empty database")
	}
}

func TestIntegrityIsRemembered(t *testing.T) {
	s, path := openTestFile(t)
	ctx := context.Background()
	if known, err := s.Integrity(ctx, time.Hour); !known || err != nil {
		t.Fatalf("known %v, %v", known, err)
	}
	for i := range 400 { // enough for many pages
		if _, err := s.DB().Exec(`INSERT INTO system_settings (key, value_json, updated_at) VALUES (?, ?, '')`, i, string(make([]byte, 900))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	junk := make([]byte, 4096)
	for i := range junk {
		junk[i] = 0xA7
	}
	for at := info.Size() / 2 / 4096 * 4096; at < info.Size(); at += 4096 {
		if _, err := f.WriteAt(junk, at); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
	if known, err := s.Integrity(ctx, time.Hour); !known || err != nil {
		t.Errorf("the last result was not used: %v, %v", known, err)
	}
	reopened, err := OpenAsItIs(path) // without anything of the old file in its memory
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if known, err := reopened.Integrity(ctx, 0); !known || err == nil {
		t.Errorf("the damage was not found: known %v, %v", known, err)
	}
	short, cancel := context.WithCancelCause(ctx)
	cancel(errors.New("no time"))
	fresh, _ := openTestFile(t)
	if known, err := fresh.Integrity(short, time.Hour); known && err != nil {
		t.Errorf("without time to wait: known %v, %v", known, err)
	}
}
