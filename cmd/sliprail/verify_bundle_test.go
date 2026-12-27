package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func buildTestBundleZip(t *testing.T, path string, files map[string][]byte, includeManifest bool) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var manifest bytes.Buffer
	for name, data := range files {
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		_, _ = fw.Write(data)
		sum := sha256.Sum256(data)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	if includeManifest {
		fw, _ := zw.Create("MANIFEST.sha256")
		_, _ = fw.Write(manifest.Bytes())
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write zip: %v", err)
	}
}

// withExport logs the export of some files, as the server does, and adds the audit events to them.
func withExport(t *testing.T, logger *audit.Logger, session, grant string, files map[string][]byte) map[string][]byte {
	t.Helper()
	ctx := context.Background()
	before, err := logger.Query(ctx, audit.QueryFilter{GrantID: grant}, true)
	if err != nil {
		t.Fatal(err)
	}
	hashes := map[string]string{}
	for name, data := range files {
		sum := sha256.Sum256(data)
		hashes[name] = hex.EncodeToString(sum[:])
	}
	exported, err := logger.Record(ctx, audit.Entry{Action: "session.evidence_exported", SessionID: session, GrantID: grant, Details: map[string]any{"files": hashes, "audit_event_count": len(before), "audit_events_sha256": hashOfEvents(before)}})
	if err != nil {
		t.Fatal(err)
	}
	var events bytes.Buffer
	if err := audit.ExportJSONL(&events, append(before, exported)); err != nil {
		t.Fatal(err)
	}
	files["audit-events.jsonl"] = events.Bytes()
	return files
}

func TestVerifyBundleCLIValidAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "bundle.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer st.Close()

	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	hmacB64 := base64.StdEncoding.EncodeToString(hmacKey)
	logger := audit.NewLogger(st, hmacKey)

	// Record 3 events (1, 2, 3), then export a session-filtered subset (seq 1 & seq 3) to simulate a real bundle!
	_, _ = logger.Record(ctx, audit.Entry{Action: "access.requested", ActorEmail: "alice@acme.au", TargetName: "syd-prod-01", GrantID: "g-1"})
	_, _ = logger.Record(ctx, audit.Entry{Action: "access.approved", ActorEmail: "bob@acme.au", TargetName: "syd-prod-01", GrantID: "g-1"})
	_, _ = logger.Record(ctx, audit.Entry{Action: "target.created", ActorEmail: "carol@acme.au", TargetName: "other-host"})
	_, _ = logger.Record(ctx, audit.Entry{Action: "session.started", ActorEmail: "alice@acme.au", TargetName: "syd-prod-01", SessionID: "ses-1", GrantID: "g-1"})

	castBytes := []byte("{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"opsadmin@syd-prod-01:~$ whoami\\r\\n\"]\n")
	castSum := sha256.Sum256(castBytes)
	castHex := hex.EncodeToString(castSum[:])
	_, _ = logger.Record(ctx, audit.Entry{Action: "session.recording_sealed", TargetName: "syd-prod-01", SessionID: "ses-1", GrantID: "g-1", Details: map[string]any{"recording_sha256": castHex}})

	metaBytes, _ := json.MarshalIndent(map[string]any{
		"recording_file_included": true,
		"session": map[string]any{
			"id":               "ses-1",
			"target_name":      "syd-prod-01",
			"user_email":       "alice@acme.au",
			"recording_sha256": castHex,
			"grant_id":         "g-1",
		},
		"grant": map[string]any{"id": "g-1", "requester_email": "alice@acme.au", "approvals": []any{map[string]any{"reviewer_email": "bob@acme.au"}}},
	}, "", "  ")

	baseFiles := withExport(t, logger, "ses-1", "g-1", map[string][]byte{
		"session-metadata.json": metaBytes,
		"commands.json":         []byte("[]\n"),
		"session-notes.json":    []byte("[]\n"),
		"recording.cast":        castBytes,
	})

	// 1. Valid bundle passes with HMAC verification (exit 0)!
	validZip := filepath.Join(dir, "valid-bundle.zip")
	buildTestBundleZip(t, validZip, baseFiles, true)
	if code := runVerifyBundle([]string{"--file", validZip, "--hmac-key", hmacB64, "--json"}); code != 0 {
		t.Fatalf("expected valid evidence bundle to pass (exit 0), got %d", code)
	}

	// 2. Attack A: Re-sign MANIFEST after tampering with audit-events.jsonl -> caught by event_hash!
	tamperedAuditFiles := make(map[string][]byte, len(baseFiles))
	for k, v := range baseFiles {
		tamperedAuditFiles[k] = v
	}
	tamperedAuditFiles["audit-events.jsonl"] = bytes.Replace(baseFiles["audit-events.jsonl"], []byte("syd-prod-01"), []byte("syd-fake-99"), 1)
	tamperedAuditZip := filepath.Join(dir, "forged-manifest-tampered-audit.zip")
	buildTestBundleZip(t, tamperedAuditZip, tamperedAuditFiles, true)
	if code := runVerifyBundle([]string{"--file", tamperedAuditZip, "--hmac-key", hmacB64}); code != 1 {
		t.Fatalf("expected forged-manifest tampered-audit bundle to fail (exit 1), got %d", code)
	}

	// 3. Attack B: Re-sign MANIFEST after tampering with recording.cast -> caught by session.recording_sha256!
	tamperedRecFiles := make(map[string][]byte, len(baseFiles))
	for k, v := range baseFiles {
		tamperedRecFiles[k] = v
	}
	tamperedRecFiles["recording.cast"] = append(append([]byte(nil), castBytes...), []byte("# tampered\n")...)
	tamperedRecZip := filepath.Join(dir, "tampered-recording.zip")
	buildTestBundleZip(t, tamperedRecZip, tamperedRecFiles, true)
	if code := runVerifyBundle([]string{"--file", tamperedRecZip}); code != 1 {
		t.Fatalf("expected tampered recording bundle to fail (exit 1), got %d", code)
	}

	// 4. Attack C: Missing MANIFEST.sha256 -> caught immediately!
	noManifestZip := filepath.Join(dir, "no-manifest.zip")
	buildTestBundleZip(t, noManifestZip, baseFiles, false)
	if code := runVerifyBundle([]string{"--file", noManifestZip}); code != 1 {
		t.Fatalf("expected missing manifest bundle to fail (exit 1), got %d", code)
	}

	// 5. Attack D: Wrong HMAC key -> caught!
	wrongHMAC := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if code := runVerifyBundle([]string{"--file", validZip, "--hmac-key", wrongHMAC}); code != 1 {
		t.Fatalf("expected wrong HMAC key to fail (exit 1), got %d", code)
	}

	// 6. Attack E: Unlisted file injected alongside an intact MANIFEST.sha256 -> caught!
	extraFileZip := filepath.Join(dir, "extra-file.zip")
	{
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		var manifest bytes.Buffer
		for name, data := range baseFiles {
			fw, _ := zw.Create(name)
			_, _ = fw.Write(data)
			sum := sha256.Sum256(data)
			fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		}
		fwM, _ := zw.Create("MANIFEST.sha256")
		_, _ = fwM.Write(manifest.Bytes())
		fwExtra, _ := zw.Create("unlisted-injected.txt")
		_, _ = fwExtra.Write([]byte("sneaky"))
		_ = zw.Close()
		_ = os.WriteFile(extraFileZip, buf.Bytes(), 0o600)
	}
	if code := runVerifyBundle([]string{"--file", extraFileZip}); code != 1 {
		t.Fatalf("expected unlisted extra file in ZIP to fail (exit 1), got %d", code)
	}

	// 6. RDP Guacamole (.guac) recording inside an Evidence Bundle verifies identically!
	guacData := []byte("4.size,1.0,4.1280,3.800;4.sync,4.1000;")
	guacSum := sha256.Sum256(guacData)
	guacHex := hex.EncodeToString(guacSum[:])
	guacMeta := fmt.Sprintf(`{"recording_file_included":true,"session":{"id":"ses-rdp-1","target_name":"mel-win-dc01","user_email":"alice@acme.au","grant_id":"g-rdp","recording_sha256":%q},"grant":{"id":"g-rdp","requester_email":"alice@acme.au"}}`, guacHex)
	_, _ = logger.Record(ctx, audit.Entry{Action: "access.requested", ActorEmail: "alice@acme.au", TargetName: "mel-win-dc01", GrantID: "g-rdp"})
	_, _ = logger.Record(ctx, audit.Entry{Action: "session.started", ActorEmail: "alice@acme.au", TargetName: "mel-win-dc01", SessionID: "ses-rdp-1", GrantID: "g-rdp"})
	_, _ = logger.Record(ctx, audit.Entry{Action: "session.recording_sealed", TargetName: "mel-win-dc01", SessionID: "ses-rdp-1", GrantID: "g-rdp", Details: map[string]any{"recording_sha256": guacHex}})
	rdpFiles := withExport(t, logger, "ses-rdp-1", "g-rdp", map[string][]byte{
		"session-metadata.json": []byte(guacMeta),
		"commands.json":         []byte("[]\n"),
		"session-notes.json":    []byte("[]\n"),
		"recording.guac":        guacData,
	})
	rdpZip := filepath.Join(dir, "rdp-guac-bundle.zip")
	buildTestBundleZip(t, rdpZip, rdpFiles, true)
	rdpRes := VerifyEvidenceBundleFile(rdpZip, hmacKey)
	if !rdpRes.Valid || !rdpRes.RecordingIncluded || !rdpRes.RecordingMatchesMeta {
		t.Fatalf("expected valid RDP .guac Evidence Bundle verification, got %+v", rdpRes)
	}

	// 7. ZipSlip path traversal entry must be rejected explicitly.
	zipSlipPath := filepath.Join(dir, "zipslip.zip")
	buildTestBundleZip(t, zipSlipPath, map[string][]byte{"../evil.txt": []byte("escape")}, true)
	slipRes := VerifyEvidenceBundleFile(zipSlipPath, nil)
	if slipRes.Valid || !strings.Contains(strings.Join(slipRes.Errors, ";"), "unsafe zip entry path") {
		t.Fatalf("expected ZipSlip entry rejected, got %+v", slipRes)
	}

	// 8. ZIP bomb / excessive entry count and oversized decompressed entry limits must fail closed!
	manyFiles := make(map[string][]byte, maxVerifyZipEntries+2)
	for i := 0; i < maxVerifyZipEntries+2; i++ {
		manyFiles[fmt.Sprintf("file-%03d.txt", i)] = []byte("x")
	}
	manyZip := filepath.Join(dir, "many-entries.zip")
	buildTestBundleZip(t, manyZip, manyFiles, false)
	manyRes := VerifyEvidenceBundleFile(manyZip, nil)
	if manyRes.Valid || !strings.Contains(strings.Join(manyRes.Errors, ";"), "exceeds safety limit") {
		t.Fatalf("expected excessive zip entries rejected, got %+v", manyRes)
	}

	oversizedZip := filepath.Join(dir, "oversized.zip")
	buildTestBundleZip(t, oversizedZip, map[string][]byte{"recording.cast": bytes.Repeat([]byte("A"), 2048)}, true)
	overRes := verifyEvidenceBundleFileWithLimits(oversizedZip, nil, 64, 1024, 4096)
	if overRes.Valid || !strings.Contains(strings.Join(overRes.Errors, ";"), "exceeds maximum allowed size") {
		t.Fatalf("expected oversized decompressed zip entry rejected, got %+v", overRes)
	}

	// 9. Symlink bundle file must be refused explicitly.
	linkBundle := filepath.Join(dir, "bundle-link.zip")
	if err := os.Symlink(validZip, linkBundle); err != nil {
		t.Fatalf("symlink bundle: %v", err)
	}
	if linkRes := VerifyEvidenceBundleFile(linkBundle, hmacKey); linkRes.Valid {
		t.Fatalf("expected symlink evidence bundle rejected, got %+v", linkRes)
	}

	// 10. Dual-recording anomaly (both recording.cast and recording.guac in same bundle) must be rejected!
	dualFiles := make(map[string][]byte, len(baseFiles)+1)
	for k, v := range baseFiles {
		dualFiles[k] = v
	}
	dualFiles["recording.guac"] = guacData
	dualZip := filepath.Join(dir, "dual-recording.zip")
	buildTestBundleZip(t, dualZip, dualFiles, true)
	if dualRes := VerifyEvidenceBundleFile(dualZip, hmacKey); dualRes.Valid || !strings.Contains(strings.Join(dualRes.Errors, ";"), "both recording.cast and recording.guac") {
		t.Fatalf("expected dual-recording bundle rejected, got %+v", dualRes)
	}

	// 11. Symlink entry inside ZIP archive must be rejected by readBoundedZipEntries!
	symlinkEntryZip := filepath.Join(dir, "symlink-entry.zip")
	{
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		hdr := &zip.FileHeader{Name: "link.txt"}
		hdr.SetMode(os.ModeSymlink | 0o777)
		fw, _ := zw.CreateHeader(hdr)
		_, _ = fw.Write([]byte("/etc/passwd"))
		_ = zw.Close()
		_ = os.WriteFile(symlinkEntryZip, buf.Bytes(), 0o600)
	}
	if symRes := VerifyEvidenceBundleFile(symlinkEntryZip, nil); symRes.Valid || !strings.Contains(strings.Join(symRes.Errors, ";"), "non-regular zip entry") {
		t.Fatalf("expected symlink entry inside ZIP rejected, got %+v", symRes)
	}

	// 12. Contradictory metadata (recording.cast present while recording_file_included=false) must fail closed!
	contradictFiles := make(map[string][]byte, len(baseFiles))
	for k, v := range baseFiles {
		contradictFiles[k] = v
	}
	contradictFiles["session-metadata.json"] = bytes.ReplaceAll(metaBytes, []byte(`"recording_file_included": true`), []byte(`"recording_file_included": false`))
	contradictZip := filepath.Join(dir, "contradict-meta.zip")
	buildTestBundleZip(t, contradictZip, contradictFiles, true)
	if cRes := VerifyEvidenceBundleFile(contradictZip, hmacKey); cRes.Valid || !strings.Contains(strings.Join(cRes.Errors, ";"), "recording_file_included=false") {
		t.Fatalf("expected contradictory recording_file_included=false rejected, got %+v", cRes)
	}

	// 13. Custom --hmac-key-env flag works cleanly without exposing key on argv.
	t.Setenv("CUSTOM_BUNDLE_HMAC", hmacB64)
	if code := runVerifyBundle([]string{"--file", validZip, "--hmac-key-env", "CUSTOM_BUNDLE_HMAC"}); code != 0 {
		t.Fatalf("expected exit 0 with --hmac-key-env on valid bundle, got %d", code)
	}
}
