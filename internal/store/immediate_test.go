package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUnusualPathsOpen(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{":memory:", "file::memory:", "file:t?mode=memory&cache=shared", filepath.Join(dir, "plain.db"), "file:" + filepath.Join(dir, "uri.db"),
		"file:" + filepath.Join(dir, "options.db") + "?_pragma=busy_timeout(1000)&cache=private", "file:" + filepath.Join(dir, "own.db") + "?_txlock=deferred"} {
		s, err := Open(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		tx, err := s.DB().BeginTx(context.Background(), nil)
		if err != nil {
			t.Errorf("%s: %v", path, err)
		} else {
			if _, err := tx.Exec(`INSERT INTO system_settings (key, value_json, updated_at, updated_by) VALUES ('t', '1', '', '')`); err != nil {
				t.Errorf("%s: %v", path, err)
			}
			if err := tx.Commit(); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		_ = s.Close()
	}
}

func TestReadersDoNotWaitForAnotherProcessThatWrites(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	server, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tx, err := server.DB().BeginTx(ctx, nil) // holds the write lock from here on
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO system_settings (key, value_json, updated_at, updated_by) VALUES ('t', '1', '', '')`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	var n int
	if err := ro.DB().QueryRow(`SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Errorf("a reader fails: %v", err)
	}
	if rtx, err := ro.DB().BeginTx(ctx, nil); err != nil {
		t.Errorf("a transaction of a reader fails: %v", err)
	} else {
		_ = rtx.Rollback()
	}
	if _, err := ro.Stats(ctx, path); err != nil {
		t.Errorf("db-stats fails: %v", err)
	}
	from, err := OpenForBackup(path)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	if err := from.BackupTo(ctx, filepath.Join(t.TempDir(), "copy.db")); err != nil {
		t.Errorf("a backup fails: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("readers waited: %v", took)
	}

	// A second process that writes waits for its turn.
	second := make(chan error, 1)
	go func() {
		cli, err := Open(path)
		if err == nil {
			defer cli.Close()
			var ctx2 = context.Background()
			tx, e := cli.DB().BeginTx(ctx2, nil)
			if err = e; err == nil {
				_, err = tx.Exec(`INSERT INTO system_settings (key, value_json, updated_at, updated_by) VALUES ('t-cli', '1', '', '')`)
				if err == nil {
					err = tx.Commit()
				}
			}
		}
		second <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Errorf("the second process: %v", err)
	}
}
