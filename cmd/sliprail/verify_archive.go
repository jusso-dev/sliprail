package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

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

	entries, readErrs := readBoundedZipEntries(zr, maxVerifyZipEntries, maxVerifyZipEntryBytes, maxVerifyZipTotalBytes)
	for _, e := range readErrs {
		fail(e)
	}
	if len(entries) == 0 {
		if len(readErrs) == 0 {
			fail("audit archive is empty")
		}
		return res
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

	// 3. Parse checkpoint.json and cryptographically verify audit-events.jsonl against it.
	cpRaw, hasCP := entries["checkpoint.json"]
	auditRaw, hasAudit := entries["audit-events.jsonl"]
	if !hasCP {
		fail("missing checkpoint.json inside audit archive")
	}
	if !hasAudit {
		fail("missing audit-events.jsonl inside audit archive")
	}
	if !hasCP || !hasAudit {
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

	cpVer, err := audit.VerifyCheckpointAgainstJSONL(cp, bytes.NewReader(auditRaw), hmacKey)
	if err != nil {
		fail(fmt.Sprintf("checkpoint verification error: %v", err))
		return res
	}
	if !cpVer.Valid {
		fail(fmt.Sprintf("checkpoint/ledger verification failed: %s", cpVer.Error))
	} else {
		res.LedgerEventsVerified = cpVer.ChainVerification.TotalEvents
	}

	// 4. If this is a time-bounded windowed archive, cross-check window-events.jsonl + window-summary.json
	//    against the cryptographically verified full audit-events.jsonl ledger.
	winEventsRaw, hasWinEvents := entries["window-events.jsonl"]
	winSummaryRaw, hasWinSummary := entries["window-summary.json"]
	if hasWinEvents || hasWinSummary {
		res.WindowIncluded = true
		if !hasWinEvents {
			fail("window-summary.json present without window-events.jsonl")
			return res
		}
		if !hasWinSummary {
			fail("window-events.jsonl present without window-summary.json")
			return res
		}

		var summary audit.ArchiveWindowSummary
		if err := json.Unmarshal(winSummaryRaw, &summary); err != nil {
			fail(fmt.Sprintf("invalid window-summary.json: %v", err))
			return res
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(summary.CheckpointSHA256)), []byte(strings.ToLower(cp.CheckpointSHA256))) != 1 {
			fail(fmt.Sprintf("window-summary.json checkpoint_sha256 (%s) does not match checkpoint.json (%s)", summary.CheckpointSHA256, cp.CheckpointSHA256))
		}
		if summary.TotalLedgerEvents != cp.TotalEvents {
			fail(fmt.Sprintf("window-summary.json total_ledger_events (%d) does not match checkpoint (%d)", summary.TotalLedgerEvents, cp.TotalEvents))
		}

		var (
			sinceTime time.Time
			untilTime time.Time
			hasSince  bool
			hasUntil  bool
		)
		if strings.TrimSpace(summary.Since) != "" {
			t, pErr := store.ParseTime(strings.TrimSpace(summary.Since))
			if pErr != nil {
				fail(fmt.Sprintf("invalid window-summary.json since timestamp %q: %v", summary.Since, pErr))
				return res
			}
			sinceTime, hasSince = t, true
		}
		if strings.TrimSpace(summary.Until) != "" {
			t, pErr := store.ParseTime(strings.TrimSpace(summary.Until))
			if pErr != nil {
				fail(fmt.Sprintf("invalid window-summary.json until timestamp %q: %v", summary.Until, pErr))
				return res
			}
			untilTime, hasUntil = t, true
		}
		if !hasSince && !hasUntil {
			fail("window-summary.json must declare at least one of since or until")
			return res
		}
		if hasSince && hasUntil && untilTime.Before(sinceTime) {
			fail(fmt.Sprintf("window-summary.json has inverted window: until (%s) precedes since (%s)", summary.Until, summary.Since))
			return res
		}

		ledgerEvents, lErr := parseJSONLEventsSlice(auditRaw)
		if lErr != nil {
			fail(fmt.Sprintf("index audit-events.jsonl: %v", lErr))
			return res
		}
		ledgerHashes := make(map[int64]string, len(ledgerEvents))
		expectedWindow := make([]audit.Event, 0, len(ledgerEvents))
		for _, lev := range ledgerEvents {
			ledgerHashes[lev.Seq] = lev.EventHash
			evTime, tErr := store.ParseTime(lev.Timestamp)
			if tErr != nil {
				continue
			}
			if hasSince && evTime.Before(sinceTime) {
				continue
			}
			if hasUntil && evTime.After(untilTime) {
				continue
			}
			expectedWindow = append(expectedWindow, lev)
		}

		winEvents, wErr := parseJSONLEventsSlice(winEventsRaw)
		if wErr != nil {
			fail(fmt.Sprintf("parse window-events.jsonl: %v", wErr))
			return res
		}
		if len(winEvents) != summary.MatchedEvents {
			fail(fmt.Sprintf("window-events.jsonl contains %d event(s) but window-summary.json declares %d", len(winEvents), summary.MatchedEvents))
		}
		if len(winEvents) != len(expectedWindow) {
			fail(fmt.Sprintf("window-events.jsonl contains %d event(s) but verified ledger has %d event(s) within declared window [%s, %s]",
				len(winEvents), len(expectedWindow), summary.Since, summary.Until))
		}
		var prevSeq int64
		for i, wev := range winEvents {
			if wev.Seq <= prevSeq {
				fail(fmt.Sprintf("window-events.jsonl sequence out of order at seq %d (prev %d)", wev.Seq, prevSeq))
				break
			}
			prevSeq = wev.Seq
			if i < len(expectedWindow) && wev.Seq != expectedWindow[i].Seq {
				fail(fmt.Sprintf("window-events.jsonl completeness mismatch at index %d: got seq %d, expected seq %d for declared window", i, wev.Seq, expectedWindow[i].Seq))
			}
			wantHash, exists := ledgerHashes[wev.Seq]
			if !exists {
				fail(fmt.Sprintf("window-events.jsonl contains seq %d not present in audit-events.jsonl", wev.Seq))
				continue
			}
			// Recompute hash of the windowed event itself and confirm it equals the verified full ledger hash!
			recomputed, hErr := audit.ComputeHash(wev)
			if hErr != nil ||
				subtle.ConstantTimeCompare([]byte(recomputed), []byte(wantHash)) != 1 ||
				subtle.ConstantTimeCompare([]byte(wev.EventHash), []byte(wantHash)) != 1 {
				fail(fmt.Sprintf("window-events.jsonl seq %d hash mismatch against verified ledger", wev.Seq))
				continue
			}
			if len(hmacKey) > 0 {
				wantHMAC := audit.ComputeHMAC(wev.EventHash, hmacKey)
				if subtle.ConstantTimeCompare([]byte(wev.HMACSig), []byte(wantHMAC)) != 1 {
					fail(fmt.Sprintf("window-events.jsonl seq %d HMAC signature mismatch", wev.Seq))
					continue
				}
			}
		}
		if len(winEvents) > 0 {
			if winEvents[0].Seq != summary.FirstSeq || winEvents[len(winEvents)-1].Seq != summary.LastSeq {
				fail(fmt.Sprintf("window-summary.json seq range (%d..%d) does not match window-events.jsonl (%d..%d)",
					summary.FirstSeq, summary.LastSeq, winEvents[0].Seq, winEvents[len(winEvents)-1].Seq))
			}
			if summary.FirstTimestamp != "" && summary.FirstTimestamp != winEvents[0].Timestamp {
				fail(fmt.Sprintf("window-summary.json first_timestamp (%s) does not match window-events.jsonl (%s)",
					summary.FirstTimestamp, winEvents[0].Timestamp))
			}
			if summary.LastTimestamp != "" && summary.LastTimestamp != winEvents[len(winEvents)-1].Timestamp {
				fail(fmt.Sprintf("window-summary.json last_timestamp (%s) does not match window-events.jsonl (%s)",
					summary.LastTimestamp, winEvents[len(winEvents)-1].Timestamp))
			}
		} else if summary.FirstSeq != 0 || summary.LastSeq != 0 || summary.FirstTimestamp != "" || summary.LastTimestamp != "" {
			fail(fmt.Sprintf("empty window-events.jsonl declares non-zero range (%d..%d, %q..%q)",
				summary.FirstSeq, summary.LastSeq, summary.FirstTimestamp, summary.LastTimestamp))
		}
		res.WindowEventsVerified = len(winEvents)
	}

	return res
}

func parseJSONLEventsSlice(raw []byte) ([]audit.Event, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	out := make([]audit.Event, 0)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec audit.SentinelRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("parse line %d: %w", lineNo, err)
		}
		ev, err := rec.ToEvent()
		if err != nil {
			return nil, fmt.Errorf("convert line %d: %w", lineNo, err)
		}
		out = append(out, ev)
	}
	return out, scanner.Err()
}

// canOpen reports whether there is a file to check. A spelling mistake must not read as if someone had changed the evidence.
func canOpen(path string) bool {
	info, err := os.Stat(path)
	if err == nil && info.IsDir() {
		err = fmt.Errorf("%s is a folder", path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nothing was checked: %v\n", err)
	}
	return err == nil
}
