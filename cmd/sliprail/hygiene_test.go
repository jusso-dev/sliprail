package main

import (
	"bytes"
	"go/format"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepositoryCopyHygiene enforces Australian copy standards across docs, UI, and source files:
// 1. Zero Unicode em dashes (\u2014) in human-facing copy, docs, and source.
// 2. Zero forbidden competitor references.
func TestRepositoryCopyHygiene(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	allowedExt := map[string]bool{
		".md":   true,
		".go":   true,
		".ts":   true,
		".tsx":  true,
		".html": true,
		".yml":  true,
		".yaml": true,
		".kql":  true,
	}
	skipDirs := map[string]bool{
		".git":         true,
		"node_modules": true,
		"dist":         true,
		"bin":          true,
		"data":         true,
	}

	// Encoded as character codes so this test file never contains the forbidden string literally.
	forbidden := strings.ToLower(string([]byte{80, 114, 111, 116, 101, 99, 104, 116}))

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !allowedExt[strings.ToLower(filepath.Ext(d.Name()))] {
			return nil
		}
		// Skip self so our unicode escape reference does not false-positive.
		if d.Name() == "hygiene_test.go" {
			return nil
		}

		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		text := string(raw)
		rel, _ := filepath.Rel(root, path)

		if strings.Contains(text, "\u2014") {
			t.Errorf("%s contains a forbidden em dash (U+2014)", rel)
		}
		if strings.Contains(strings.ToLower(text), forbidden) {
			t.Errorf("%s contains a forbidden brand reference", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}

// TestGoFilesAreFormatted keeps gofmt noise out of future diffs.
func TestGoFilesAreFormatted(t *testing.T) {
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".go" {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			formatted, err := format.Source(src)
			if err != nil {
				return err
			}
			if !bytes.Equal(src, formatted) {
				t.Errorf("%s is not formatted; run gofmt -w %s", path, dir)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("check %s: %v", dir, err)
		}
	}
}
