package main

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// AuditArchiveVerificationResult summarises offline cryptographic verification of a signed Sliprail audit ledger ZIP.
type AuditArchiveVerificationResult struct {
	Valid                bool     `json:"valid"`
	File                 string   `json:"file"`
	Organisation         string   `json:"organisation,omitempty"`
	DataResidency        string   `json:"data_residency,omitempty"`
	FilesVerified        int      `json:"files_verified"`
	LedgerEventsVerified int64    `json:"ledger_events_verified"`
	CheckpointSeq        int64    `json:"checkpoint_seq"`
	CheckpointHead       string   `json:"checkpoint_head,omitempty"`
	WindowIncluded       bool     `json:"window_included"`
	WindowEventsVerified int      `json:"window_events_verified,omitempty"`
	HMACChecked          bool     `json:"hmac_checked"`
	Errors               []string `json:"errors,omitempty"`
	VerifiedAt           string   `json:"verified_at"`
}

func runVerifyArchive(args []string) int {
	fs := flag.NewFlagSet("verify-archive", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to Sliprail signed audit archive (.zip)")
	hmacB64 := fs.String("hmac-key", "", "Optional base64 HMAC key (prefer --hmac-key-env to avoid argv exposure)")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 HMAC key")
	asJSON := fs.Bool("json", false, "Output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(os.Stderr, "--file is required")
		return 2
	}

	rawHMAC := strings.TrimSpace(*hmacB64)
	if rawHMAC == "" {
		if envName := strings.TrimSpace(*hmacEnv); envName != "" {
			rawHMAC = strings.TrimSpace(os.Getenv(envName))
		}
	}
	var hmacKey []byte
	if rawHMAC != "" {
		decoded, err := decodeBase64Flexible(rawHMAC)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid base64 HMAC key: %v\n", err)
			return 2
		}
		hmacKey = decoded
		defer vault.ZeroBytes(hmacKey)
	}

	if !*asJSON && !canOpen(*filePath) {
		return 1
	}
	res := VerifyAuditArchiveFile(*filePath, hmacKey)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.Valid {
		fmt.Printf("OK: this audit archive is intact: %s\n", res.File)
		fmt.Printf("It has the whole audit log up to event %d. %s\n", res.CheckpointSeq, signatures(res.HMACChecked))
		if res.WindowIncluded {
			fmt.Printf("%s of the time that was asked for.\n", map[bool]string{true: "1 event is", false: fmt.Sprintf("%d events are", res.WindowEventsVerified)}[res.WindowEventsVerified == 1])
		}
	} else {
		fmt.Fprintf(os.Stderr, "FAILED: this audit archive is not complete, or someone has changed it: %s\n", res.File)
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}

	if !res.Valid {
		return 1
	}
	return 0
}

// VerifyAuditArchiveFile performs standalone offline cryptographic verification of a Sliprail signed audit archive ZIP
// (both full 4-file ledgers and 6-file time-bounded windowed archives), checking MANIFEST.sha256, rejecting injected
// files, verifying checkpoint.json + audit-events.jsonl hash/HMAC integrity, and cross-checking window-events.jsonl
// against the verified full ledger.
func VerifyAuditArchiveFile(zipPath string, hmacKey []byte) AuditArchiveVerificationResult {
	res := AuditArchiveVerificationResult{
		Valid:       true,
		File:        zipPath,
		HMACChecked: len(hmacKey) > 0,
		VerifiedAt:  store.FormatTime(store.NowUTC()),
	}
	fail := func(msg string) {
		res.Valid = false
		res.Errors = append(res.Errors, msg)
	}

	zf, zfi, err := openExistingRegularFile(zipPath, "audit archive")
	if err != nil {
		fail(err.Error())
		return res
	}
	defer zf.Close()
	zr, err := zip.NewReader(zf, zfi.Size())
	if err != nil {
		fail(fmt.Sprintf("open zip archive: %v", err))
		return res
	}

	if len(zr.File) > maxVerifyZipEntries {
		fail(fmt.Sprintf("zip archive contains %d entries (exceeds safety limit of %d)", len(zr.File), maxVerifyZipEntries))
		return res
	}
	logs, others := splitArchive(zr, fail)
	entries, readErrs := readBoundedZipEntries(others, maxVerifyZipEntries, maxVerifyZipEntryBytes, maxVerifyZipTotalBytes)
	for _, e := range readErrs {
		fail(e)
	}
	if len(entries) == 0 {
		if len(readErrs) == 0 && len(logs) == 0 {
			fail("audit archive is empty")
		}
		if len(logs) == 0 {
			return res
		}
	}

	manifestRaw, ok := entries["MANIFEST.sha256"]
	if !ok {
		fail("missing MANIFEST.sha256 inside audit archive")
		return res
	}

	manifestFiles := make(map[string]string)
	for lineNo, rawLine := range strings.Split(strings.TrimSpace(string(manifestRaw)), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || len(parts[0]) != 64 || strings.TrimSpace(parts[1]) == "" {
			fail(fmt.Sprintf("malformed MANIFEST.sha256 line %d: %q", lineNo+1, line))
			continue
		}
		if _, decErr := hex.DecodeString(parts[0]); decErr != nil {
			fail(fmt.Sprintf("invalid hex digest in MANIFEST.sha256 line %d: %q", lineNo+1, line))
			continue
		}
		name := parts[1]
		if name == "MANIFEST.sha256" {
			fail("MANIFEST.sha256 must not list itself")
			continue
		}
		if _, dup := manifestFiles[name]; dup {
			fail(fmt.Sprintf("duplicate entry %q in MANIFEST.sha256", name))
			continue
		}
		manifestFiles[name] = strings.ToLower(parts[0])
	}
	if len(manifestFiles) == 0 {
		fail("MANIFEST.sha256 contains no file digests")
		return res
	}

	// 1. Verify every manifest entry exists and matches its SHA-256 digest.
	for name, wantHex := range manifestFiles {
		if logs[name] != nil {
			continue // its hash comes with the check of its events
		}
		data, exists := entries[name]
		if !exists {
			fail(fmt.Sprintf("manifest entry %q is missing from archive", name))
			continue
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
			fail(fmt.Sprintf("SHA-256 mismatch for %q: manifest=%s actual=%s", name, wantHex, gotHex))
			continue
		}
		res.FilesVerified++
	}

	// 2. Reject any extra unlisted files injected into the archive.
	for name := range entries {
		if name == "MANIFEST.sha256" {
			continue
		}
		if _, listed := manifestFiles[name]; !listed {
			fail(fmt.Sprintf("unlisted file %q present in archive outside MANIFEST.sha256", name))
		}
	}
	for name := range logs {
		if _, listed := manifestFiles[name]; !listed {
			fail(fmt.Sprintf("unlisted file %q present in archive outside MANIFEST.sha256", name))
		}
	}

	// 3. Parse checkpoint.json and cryptographically verify audit-events.jsonl against it.
	cpRaw, hasCP := entries["checkpoint.json"]
	if !hasCP {
		fail("missing checkpoint.json inside audit archive")
	}
	if logs[ledgerFile] == nil {
		fail("missing audit-events.jsonl inside audit archive")
	}
	if !hasCP || logs[ledgerFile] == nil {
		return res
	}

	var cp audit.Checkpoint
	if err := json.Unmarshal(cpRaw, &cp); err != nil {
		fail(fmt.Sprintf("invalid checkpoint.json: %v", err))
		return res
	}
	res.Organisation = cp.Organisation
	res.DataResidency = cp.DataResidency
	res.CheckpointSeq = cp.LastSeq
	res.CheckpointHead = cp.HeadHash

	// 4. An archive for certain dates also has the events of that time in a file of their own.
	var window *windowCheck
	winSummaryRaw, hasWinSummary := entries["window-summary.json"]
	if logs[windowFile] != nil || hasWinSummary {
		res.WindowIncluded = true
		switch {
		case logs[windowFile] == nil:
			fail("window-summary.json present without window-events.jsonl")
		case !hasWinSummary:
			fail("window-events.jsonl present without window-summary.json")
		default:
			if window, err = newWindowCheck(winSummaryRaw, cp, hmacKey, fail); err != nil {
				fail(err.Error())
			}
		}
	}
	var windowLog *logStream
	if logs[windowFile] != nil {
		if windowLog, err = openLog(logs[windowFile]); err != nil {
			fail(err.Error())
			return res
		}
		if window != nil {
			window.lines = bufio.NewScanner(windowLog.read)
			window.lines.Buffer(make([]byte, 64*1024), 4*1024*1024)
		}
	}

	// 5. Verify the whole log against the checkpoint, and the window against the log.
	ledger, err := openLog(logs[ledgerFile])
	if err != nil {
		fail(err.Error())
		return res
	}
	var each func(audit.Event)
	if window != nil {
		each = window.see
	}
	cpVer, err := audit.VerifyCheckpointAgainstJSONLEach(cp, ledger.read, hmacKey, each)
	switch {
	case err != nil:
		fail(fmt.Sprintf("checkpoint verification error: %v", err))
	case !cpVer.Valid:
		fail(fmt.Sprintf("checkpoint/ledger verification failed: %s", cpVer.Error))
	default:
		res.LedgerEventsVerified = cpVer.ChainVerification.TotalEvents
	}
	if window != nil {
		window.finish()
		res.WindowEventsVerified = window.got
	}
	for _, log := range []*logStream{ledger, windowLog} {
		if log == nil {
			continue
		}
		want, listed := manifestFiles[log.name]
		if !listed {
			_ = log.file.Close() // that has been reported
			continue
		}
		if err := log.finish(want); err != nil {
			fail(err.Error())
			continue
		}
		res.FilesVerified++
	}
	return res
}
