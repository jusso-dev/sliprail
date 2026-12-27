package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

func TestVerifyArchiveCLIValidWindowedAndAdversarialTamperDetection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	st, err := store.Open(filepath.Join(dir, "archive-verify.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	hmacB64 := base64.StdEncoding.EncodeToString(hmacKey)
	logger := audit.NewLogger(st, hmacKey)

	t1 := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	for i, ts := range []time.Time{t1, t2, t3} {
		if _, err := logger.Record(ctx, audit.Entry{
			Timestamp:  ts,
			Action:     "session.started",
			Outcome:    "success",
			ActorEmail: "alice@acme.au",
			TargetName: fmt.Sprintf("syd-host-%d", i+1),
		}); err != nil {
			t.Fatalf("record audit event %d: %v", i+1, err)
		}
	}

	// 1. Valid full 4-file signed audit archive passes offline CLI verification!
	fullBytes, _, err := logger.BuildSignedAuditArchive(ctx, "Acme IT AU", "Australia (Sydney)")
	if err != nil {
		t.Fatalf("build full audit archive: %v", err)
	}
	fullPath := filepath.Join(dir, "full-archive.zip")
	if err := os.WriteFile(fullPath, fullBytes, 0o600); err != nil {
		t.Fatalf("write full archive: %v", err)
	}
	if code := runVerifyArchive([]string{"--file", fullPath, "--hmac-key", hmacB64, "--json"}); code != 0 {
		t.Fatalf("expected exit 0 on valid full audit archive, got %d", code)
	}

	// 2. Valid 6-file time-bounded windowed archive passes and verifies window slice!
	winBytes, _, _, err := logger.BuildSignedAuditArchiveWindow(ctx, "Acme IT AU", "Australia (Sydney)", "2026-12-15", "2026-12-26")
	if err != nil {
		t.Fatalf("build windowed audit archive: %v", err)
	}
	winPath := filepath.Join(dir, "window-archive.zip")
	if err := os.WriteFile(winPath, winBytes, 0o600); err != nil {
		t.Fatalf("write windowed archive: %v", err)
	}
	winRes := VerifyAuditArchiveFile(winPath, hmacKey)
	if !winRes.Valid || !winRes.WindowIncluded || winRes.WindowEventsVerified != 2 || winRes.LedgerEventsVerified != 3 || !winRes.HMACChecked {
		t.Fatalf("expected valid 2-of-3 windowed archive verification, got: %+v", winRes)
	}
	if code := runVerifyArchive([]string{"--file", winPath, "--hmac-key", hmacB64}); code != 0 {
		t.Fatalf("expected exit 0 on valid windowed archive CLI, got %d", code)
	}

	// Helper to clone and mutate entries inside a ZIP (optionally regenerating MANIFEST.sha256 to simulate forgery).
	mutateArchive := func(src []byte, name string, reforgeManifest bool, mutate func(entries map[string][]byte)) string {
		zr, rErr := zip.NewReader(bytes.NewReader(src), int64(len(src)))
		if rErr != nil {
			t.Fatalf("open src zip: %v", rErr)
		}
		entries := make(map[string][]byte, len(zr.File))
		order := make([]string, 0, len(zr.File))
		for _, f := range zr.File {
			rc, _ := f.Open()
			data, _ := io.ReadAll(rc)
			_ = rc.Close()
			entries[f.Name] = data
			order = append(order, f.Name)
		}
		mutate(entries)
		if reforgeManifest {
			var mb bytes.Buffer
			for k, v := range entries {
				if k == "MANIFEST.sha256" {
					continue
				}
				sum := sha256.Sum256(v)
				fmt.Fprintf(&mb, "%s  %s\n", hex.EncodeToString(sum[:]), k)
			}
			entries["MANIFEST.sha256"] = mb.Bytes()
		}
		var out bytes.Buffer
		zw := zip.NewWriter(&out)
		written := map[string]bool{}
		for _, k := range order {
			if data, ok := entries[k]; ok {
				fw, _ := zw.Create(k)
				_, _ = fw.Write(data)
				written[k] = true
			}
		}
		for k, data := range entries {
			if !written[k] {
				fw, _ := zw.Create(k)
				_, _ = fw.Write(data)
			}
		}
		_ = zw.Close()
		outPath := filepath.Join(dir, name)
		if err := os.WriteFile(outPath, out.Bytes(), 0o600); err != nil {
			t.Fatalf("write mutated zip %s: %v", name, err)
		}
		return outPath
	}

	// 3. Adversarial: wrong HMAC key must fail!
	wrongKey := make([]byte, 32)
	_, _ = rand.Read(wrongKey)
	if code := runVerifyArchive([]string{"--file", winPath, "--hmac-key", base64.StdEncoding.EncodeToString(wrongKey)}); code != 1 {
		t.Fatalf("expected exit 1 with wrong HMAC key, got %d", code)
	}

	// 4. Adversarial: attacker tampers window-events.jsonl AND reforges MANIFEST.sha256 -> caught by cross-check!
	tamperedWindow := mutateArchive(winBytes, "tampered-window.zip", true, func(entries map[string][]byte) {
		entries["window-events.jsonl"] = bytes.ReplaceAll(entries["window-events.jsonl"], []byte("syd-host-2"), []byte("syd-clean-2"))
	})
	if res := VerifyAuditArchiveFile(tamperedWindow, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "hash mismatch") {
		t.Fatalf("expected tampered window-events.jsonl to fail hash cross-check, got %+v", res)
	}

	// 5. Adversarial: attacker lies in window-summary.json matched_events AND reforges MANIFEST.sha256 -> caught!
	tamperedSummary := mutateArchive(winBytes, "tampered-summary.zip", true, func(entries map[string][]byte) {
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte(`"matched_events": 2`), []byte(`"matched_events": 99`))
	})
	if res := VerifyAuditArchiveFile(tamperedSummary, hmacKey); res.Valid {
		t.Fatalf("expected tampered window-summary.json to fail verification, got %+v", res)
	}

	// 6. Adversarial: attacker injects an unlisted file outside MANIFEST.sha256 -> caught!
	injected := mutateArchive(fullBytes, "injected.zip", false, func(entries map[string][]byte) {
		entries["rogue.txt"] = []byte("unlisted payload")
	})
	if res := VerifyAuditArchiveFile(injected, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "unlisted file") {
		t.Fatalf("expected injected unlisted file to fail verification, got %+v", res)
	}

	// 7. Adversarial: attacker deletes MANIFEST.sha256 -> caught!
	noManifest := mutateArchive(fullBytes, "no-manifest.zip", false, func(entries map[string][]byte) {
		delete(entries, "MANIFEST.sha256")
	})
	if res := VerifyAuditArchiveFile(noManifest, hmacKey); res.Valid {
		t.Fatalf("expected missing MANIFEST.sha256 to fail verification, got %+v", res)
	}

	// 8. Adversarial: attacker strips HmacSignature inside window-events.jsonl and reforges manifest -> caught!
	strippedHMAC := mutateArchive(winBytes, "stripped-window-hmac.zip", true, func(entries map[string][]byte) {
		entries["window-events.jsonl"] = bytes.ReplaceAll(entries["window-events.jsonl"], []byte(`"HmacSignature":"`), []byte(`"HmacSignature":"deadbeef`))
	})
	if res := VerifyAuditArchiveFile(strippedHMAC, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "HMAC signature mismatch") {
		t.Fatalf("expected corrupted window-events.jsonl HMAC to fail verification, got %+v", res)
	}

	// 9. Symlink archive path must be rejected explicitly.
	linkArchive := filepath.Join(dir, "archive-link.zip")
	if err := os.Symlink(fullPath, linkArchive); err != nil {
		t.Fatalf("symlink archive: %v", err)
	}
	if res := VerifyAuditArchiveFile(linkArchive, hmacKey); res.Valid {
		t.Fatalf("expected symlink archive path to fail verification, got %+v", res)
	}

	// 10. Adversarial: attacker alters first_timestamp in window-summary.json and reforges MANIFEST -> caught!
	tamperedTS := mutateArchive(winBytes, "tampered-window-ts.zip", true, func(entries map[string][]byte) {
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte("2026-12-20T02:00:00.000Z"), []byte("2026-12-21T02:00:00.000Z"))
	})
	if res := VerifyAuditArchiveFile(tamperedTS, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "first_timestamp") {
		t.Fatalf("expected tampered window-summary.json first_timestamp to fail verification, got %+v", res)
	}

	// 11. Adversarial: attacker omits an incriminating in-window event from window-events.jsonl, updates
	//     window-summary.json to claim matched_events=1, and reforges MANIFEST.sha256 -> caught by completeness check!
	omittedEvent := mutateArchive(winBytes, "omitted-window-event.zip", true, func(entries map[string][]byte) {
		lines := strings.Split(strings.TrimSpace(string(entries["window-events.jsonl"])), "\n")
		entries["window-events.jsonl"] = []byte(lines[0] + "\n")
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte(`"matched_events": 2`), []byte(`"matched_events": 1`))
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte(`"last_seq": 3`), []byte(`"last_seq": 2`))
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte("2026-12-25T03:00:00.000Z"), []byte("2026-12-20T02:00:00.000Z"))
	})
	if res := VerifyAuditArchiveFile(omittedEvent, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "verified ledger has 2 event(s) within declared window") {
		t.Fatalf("expected omitted window event to fail completeness verification, got %+v", res)
	}

	// 12. Adversarial: attacker injects out-of-window seq 1 into window-events.jsonl, updates summary and manifest -> caught!
	injectedOutOfWindow := mutateArchive(winBytes, "out-of-window-event.zip", true, func(entries map[string][]byte) {
		allLines := strings.Split(strings.TrimSpace(string(entries["audit-events.jsonl"])), "\n")
		entries["window-events.jsonl"] = []byte(strings.Join(allLines, "\n") + "\n")
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte(`"matched_events": 2`), []byte(`"matched_events": 3`))
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte(`"first_seq": 2`), []byte(`"first_seq": 1`))
		entries["window-summary.json"] = bytes.ReplaceAll(entries["window-summary.json"], []byte("2026-12-20T02:00:00.000Z"), []byte("2026-12-10T01:00:00.000Z"))
	})
	if res := VerifyAuditArchiveFile(injectedOutOfWindow, hmacKey); res.Valid || !strings.Contains(strings.Join(res.Errors, ";"), "verified ledger has 2 event(s) within declared window") {
		t.Fatalf("expected out-of-window injected event to fail completeness verification, got %+v", res)
	}

	// 13. Custom --hmac-key-env reads HMAC key safely from environment without exposing it in argv.
	t.Setenv("CUSTOM_ARCHIVE_HMAC", hmacB64)
	if code := runVerifyArchive([]string{"--file", winPath, "--hmac-key-env", "CUSTOM_ARCHIVE_HMAC"}); code != 0 {
		t.Fatalf("expected exit 0 with --hmac-key-env, got %d", code)
	}
}
