package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Events from before signing was turned on have no signature. An archive of that time is genuine all the same.
func TestArchiveOfTheTimeBeforeSigning(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := range 5 {
		if _, err := audit.NewLogger(st, nil).Record(ctx, audit.Entry{Timestamp: day.AddDate(0, 0, i), Action: "session.command"}); err != nil {
			t.Fatal(err)
		}
	}
	key := bytes.Repeat([]byte{3}, 32)
	logger := audit.NewLogger(st, key)
	if err := logger.PrepareSigning(ctx); err != nil {
		t.Fatal(err)
	}
	raw, _, _, err := logger.BuildSignedAuditArchiveWindow(ctx, "Acme", "Australia", "2026-12-01", "2026-12-04")
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte) AuditArchiveVerificationResult {
		path := filepath.Join(t.TempDir(), "a.zip")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return VerifyAuditArchiveFile(path, key)
	}
	if res := check(raw); !res.Valid {
		t.Errorf("a genuine archive: %v", res.Errors)
	}

	// The same archive with very many wrong lines at the end of the window. It must not take the time to read them all.
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var manifest strings.Builder
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		text, _ := io.ReadAll(rc)
		switch f.Name {
		case "window-events.jsonl":
			last := text[bytes.LastIndexByte(text[:len(text)-1], '\n')+1:]
			text = append(text, bytes.Repeat(last, 300_000)...)
		case "MANIFEST.sha256":
			text = []byte(manifest.String())
		}
		sum := sha256.Sum256(text)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), f.Name)
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(text)
	}
	_ = zw.Close()
	if res := check(out.Bytes()); res.Valid || !strings.Contains(strings.Join(res.Errors, "; "), "not read to its end") {
		t.Errorf("valid %v, %v", res.Valid, res.Errors)
	}
}
