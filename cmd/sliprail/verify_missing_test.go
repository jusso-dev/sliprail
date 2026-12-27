package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A mistyped file name must not read as if someone had changed the evidence.
func TestAMissingFileIsNotCalledChanged(t *testing.T) {
	for command, run := range map[string]func([]string) int{"verify-archive": runVerifyArchive, "verify-bundle": runVerifyBundle} {
		for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "audit-q4.zip"), "a folder": t.TempDir()} {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			real := os.Stderr
			os.Stderr = w
			code := run([]string{"--file", path})
			os.Stderr = real
			_ = w.Close()
			got, _ := io.ReadAll(r)
			if code != 1 || !strings.HasPrefix(string(got), "nothing was checked: ") || strings.Contains(string(got), "changed") {
				t.Errorf("%s, %s: code %d, %s", command, name, code, got)
			}
		}
	}
}
