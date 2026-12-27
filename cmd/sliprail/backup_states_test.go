package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func outputOf(t *testing.T, fn func() int) (code int, text string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() { raw, _ := io.ReadAll(r); done <- string(raw) }()
	code = fn()
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = w.Close()
	return code, <-done
}

func databaseWithEvents(t *testing.T, events int) (dir, path string, st *store.Store) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "sliprail.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st, nil)
	for range events {
		if _, err := log.Record(context.Background(), audit.Entry{Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	return dir, path, st
}

func TestBackupInEachState(t *testing.T) {
	names := func(dir string) string {
		entries, _ := os.ReadDir(dir)
		var out []string
		for _, e := range entries {
			info, _ := e.Info()
			out = append(out, e.Name()+" "+info.Mode().String())
		}
		return strings.Join(out, ", ")
	}
	t.Run("the server has stopped", func(t *testing.T) {
		dir, path, st := databaseWithEvents(t, 5)
		_ = st.Close()
		code, text := outputOf(t, func() int { return runBackup([]string{"--db", path, "--out", filepath.Join(t.TempDir(), "b.db")}) })
		t.Logf("exit %d: %s; left behind: %s", code, text, names(dir))
		if code != 0 {
			t.Error("a backup of a stopped server fails")
		}
		again, err := store.Open(path)
		if err != nil {
			t.Fatalf("the server does not start after the backup: %v", err)
		}
		_ = again.Close()
	})
	t.Run("the folder is read only", func(t *testing.T) {
		dir, path, st := databaseWithEvents(t, 5)
		_ = st.Close()
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		code, text := outputOf(t, func() int { return runBackup([]string{"--db", path, "--out", filepath.Join(t.TempDir(), "b.db")}) })
		t.Logf("backup: exit %d: %s", code, text)
		code, text = outputOf(t, func() int { return runRestoreCheck([]string{"--db", path}) })
		t.Logf("restore-check of the database itself: exit %d: %s", code, text)
	})
	t.Run("the server crashed", func(t *testing.T) {
		dir, path, st := databaseWithEvents(t, 5)
		other := t.TempDir()
		for _, suffix := range []string{"", "-wal"} { // as after a power cut, without the shared memory file
			raw, err := os.ReadFile(path + suffix)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "sliprail.db"+suffix), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()
		_ = dir
		code, text := outputOf(t, func() int {
			return runBackup([]string{"--db", filepath.Join(other, "sliprail.db"), "--out", filepath.Join(t.TempDir(), "b.db")})
		})
		t.Logf("exit %d: %s", code, text)
		if code != 0 || !strings.Contains(text, "5 events") {
			t.Error("the backup after a crash is not complete")
		}
	})
	t.Run("the server is busy", func(t *testing.T) {
		_, path, st := databaseWithEvents(t, 200)
		defer st.Close()
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			log := audit.NewLogger(st, nil)
			for ctx.Err() == nil {
				if _, err := log.Record(context.Background(), audit.Entry{Action: "test.event"}); err != nil {
					t.Errorf("the server could not write during the backup: %v", err)
					return
				}
			}
		}()
		for range 5 {
			code, text := outputOf(t, func() int { return runBackup([]string{"--db", path, "--out", filepath.Join(t.TempDir(), "b.db")}) })
			if code != 0 {
				t.Errorf("exit %d: %s", code, text)
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		<-stopped
	})
	t.Run("a backup in a read-only folder can be checked", func(t *testing.T) {
		_, path, st := databaseWithEvents(t, 5)
		out := t.TempDir()
		backup := filepath.Join(out, "b.db")
		if code, text := outputOf(t, func() int { return runBackup([]string{"--db", path, "--out", backup}) }); code != 0 {
			t.Fatal(text)
		}
		_ = st.Close()
		if err := os.Chmod(out, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(out, 0o700)
		code, text := outputOf(t, func() int { return runRestoreCheck([]string{"--db", backup}) })
		t.Logf("exit %d: %s", code, text)
		if code != 0 {
			t.Error("the check fails")
		}
	})
	t.Run("the database belongs to someone else", func(t *testing.T) {
		_, path, st := databaseWithEvents(t, 5)
		_ = st.Close()
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		code, text := outputOf(t, func() int { return runBackup([]string{"--db", path, "--out", filepath.Join(t.TempDir(), "b.db")}) })
		t.Logf("exit %d: %s", code, text)
		if code == 0 {
			t.Error("this cannot work")
		}
	})
}
