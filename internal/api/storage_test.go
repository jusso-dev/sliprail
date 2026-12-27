package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecordingsUsageIsReusedForAMinute(t *testing.T) {
	dir := t.TempDir()
	add := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("12345"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var u recordingsUsage
	now := time.Now()
	add("a.cast")
	if got := u.get(dir, now); got.FileCount != 1 || got.TotalBytes != 5 {
		t.Fatalf("first measurement: %+v", got)
	}
	add("b.cast")
	if got := u.get(dir, now.Add(59*time.Second)); got.FileCount != 1 {
		t.Fatalf("expected the remembered result, got %+v", got)
	}
	if got := u.get(dir, now.Add(time.Minute)); got.FileCount != 2 || got.TotalBytes != 10 {
		t.Fatalf("expected a fresh measurement after a minute, got %+v", got)
	}
}
