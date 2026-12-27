package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// BundleVerificationResult summarises offline forensic verification of a Sliprail Evidence Bundle ZIP.
type BundleVerificationResult struct {
	Valid                bool     `json:"valid"`
	File                 string   `json:"file"`
	SessionID            string   `json:"session_id,omitempty"`
	TargetName           string   `json:"target_name,omitempty"`
	Operator             string   `json:"operator,omitempty"`
	FilesVerified        int      `json:"files_verified"`
	RecordingIncluded    bool     `json:"recording_included"`
	RecordingMatchesMeta bool     `json:"recording_matches_meta"`
	AuditEventsVerified  int64    `json:"audit_events_verified"`
	HMACChecked          bool     `json:"hmac_checked"`
	Errors               []string `json:"errors,omitempty"`
	SessionOpen          bool     `json:"session_open"` // when it was exported, so it is not complete
	VerifiedAt           string   `json:"verified_at"`

	recordingSHA256 string // as the audit log has it
}

func runVerifyBundle(args []string) int {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to Sliprail forensic Evidence Bundle (.zip)")
	hmacB64 := fs.String("hmac-key", "", "Optional base64 HMAC key (prefer --hmac-key-env to avoid argv exposure)")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 HMAC key")
	asJSON := fs.Bool("json", false, "Output verification report as JSON")
	recording := fs.String("recording", "", "Recording that was downloaded on its own, because it is too large for the bundle")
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
	res := VerifyEvidenceBundleFile(*filePath, hmacKey)
	if path := strings.TrimSpace(*recording); path != "" {
		if err := checkSeparateRecording(path, res.recordingSHA256); err != nil {
			res.Valid, res.Errors = false, append(res.Errors, err.Error())
		} else {
			res.RecordingMatchesMeta = true
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.Valid {
		fmt.Printf("OK: this evidence bundle is intact: %s\n", res.File)
		fmt.Printf("It is about the session of %s on %s (%s), with %s.\n", res.Operator, res.TargetName, res.SessionID, count(res.AuditEventsVerified, "audit event"))
		if res.RecordingIncluded && res.RecordingMatchesMeta && !res.SessionOpen {
			fmt.Println("The recording is in it, and has not changed since the session ended.")
		}
		if res.SessionOpen {
			fmt.Println("The session was still open when this was exported, so the bundle is not complete.")
		}
		switch {
		case res.RecordingIncluded:
		case res.RecordingMatchesMeta:
			fmt.Printf("%s is the recording of this session.\n", *recording)
		default:
			fmt.Println("The recording is not in this bundle. README.txt says why. If you downloaded it on its own, check it with --recording <file>.")
		}
		if !res.HMACChecked {
			fmt.Println("The signatures were not checked. Without the signing key, this shows that the files fit together, but not that they come from your server. Compare the audit events with the copy in your SIEM.")
		}
	} else {
		fmt.Fprintf(os.Stderr, "FAILED: this evidence bundle is not complete, or someone has changed it: %s\n", res.File)
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}

	if !res.Valid {
		return 1
	}
	return 0
}

const (
	maxVerifyZipEntries    = 64
	maxVerifyZipEntryBytes = 128 << 20 // 128 MiB per archive entry
	maxVerifyZipTotalBytes = 256 << 20 // 256 MiB total decompressed archive budget
)

func readBoundedZipEntries(zr *zip.Reader, maxEntries int, maxEntryBytes, maxTotalBytes int64) (map[string][]byte, []string) {
	var errs []string
	if len(zr.File) > maxEntries {
		return nil, []string{fmt.Sprintf("zip archive contains %d entries (exceeds safety limit of %d)", len(zr.File), maxEntries)}
	}
	entries := make(map[string][]byte, len(zr.File))
	var totalBytes int64
	for _, f := range zr.File {
		if !isSafeArchiveEntryName(f.Name) {
			errs = append(errs, fmt.Sprintf("unsafe zip entry path %q", f.Name))
			continue
		}
		if _, dup := entries[f.Name]; dup {
			errs = append(errs, fmt.Sprintf("duplicate zip entry %q", f.Name))
			continue
		}
		mode := f.FileInfo().Mode()
		if mode.IsDir() {
			errs = append(errs, fmt.Sprintf("unexpected directory entry %q in archive", f.Name))
			continue
		}
		if mode&os.ModeSymlink != 0 || !mode.IsRegular() {
			errs = append(errs, fmt.Sprintf("non-regular zip entry %q (mode %s) rejected", f.Name, mode))
			continue
		}
		rc, openErr := f.Open()
		if openErr != nil {
			errs = append(errs, fmt.Sprintf("read zip entry %q: %v", f.Name, openErr))
			continue
		}
		remaining := maxTotalBytes - totalBytes
		if remaining < 0 {
			remaining = 0
		}
		limit := maxEntryBytes
		if remaining < limit {
			limit = remaining
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, limit+1))
		_ = rc.Close()
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("read zip entry %q: %v", f.Name, readErr))
			continue
		}
		if int64(len(data)) > maxEntryBytes {
			errs = append(errs, fmt.Sprintf("zip entry %q exceeds maximum allowed size (%d bytes)", f.Name, maxEntryBytes))
			continue
		}
		if totalBytes+int64(len(data)) > maxTotalBytes {
			errs = append(errs, fmt.Sprintf("zip archive decompressed size exceeds safety limit (%d bytes)", maxTotalBytes))
			return entries, errs
		}
		totalBytes += int64(len(data))
		entries[f.Name] = data
	}
	return entries, errs
}

func isSafeArchiveEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// VerifyEvidenceBundleFile performs standalone offline cryptographic chain-of-custody verification
// over a Sliprail forensic Evidence Bundle ZIP archive.
func VerifyEvidenceBundleFile(zipPath string, hmacKey []byte) BundleVerificationResult {
	return verifyEvidenceBundleFileWithLimits(zipPath, hmacKey, maxVerifyZipEntries, maxVerifyZipEntryBytes, maxVerifyZipTotalBytes)
}

func verifyEvidenceBundleFileWithLimits(zipPath string, hmacKey []byte, maxEntries int, maxEntryBytes, maxTotalBytes int64) BundleVerificationResult {
	res := BundleVerificationResult{
		Valid:       true,
		File:        zipPath,
		HMACChecked: len(hmacKey) > 0,
		VerifiedAt:  store.FormatTime(store.NowUTC()),
	}
	fail := func(msg string) {
		res.Valid = false
		res.Errors = append(res.Errors, msg)
	}

	zf, zfi, err := openExistingRegularFile(zipPath, "evidence bundle")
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

	entries, readErrs := readBoundedZipEntries(zr, maxEntries, maxEntryBytes, maxTotalBytes)
	for _, e := range readErrs {
		fail(e)
	}
	if len(entries) == 0 {
		if len(readErrs) == 0 {
			fail("evidence bundle archive is empty")
		}
		return res
	}

	manifestRaw, ok := entries["MANIFEST.sha256"]
	if !ok {
		fail("missing MANIFEST.sha256 inside evidence bundle")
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

	// 3. Cross-check session-metadata.json against recording.cast SHA-256.
	metaRaw, hasMeta := entries["session-metadata.json"]
	if !hasMeta {
		fail("missing session-metadata.json")
	} else {
		var meta struct {
			RecordingFileIncluded bool `json:"recording_file_included"`
			Session               struct {
				ID              string `json:"id"`
				TargetName      string `json:"target_name"`
				UserEmail       string `json:"user_email"`
				RecordingSHA256 string `json:"recording_sha256"`
				Status          string `json:"status"`
			} `json:"session"`
		}
		if err := json.Unmarshal(metaRaw, &meta); err != nil {
			fail(fmt.Sprintf("invalid session-metadata.json: %v", err))
		} else {
			res.SessionID = meta.Session.ID
			res.TargetName = meta.Session.TargetName
			res.Operator = meta.Session.UserEmail
			res.SessionOpen = meta.Session.Status == "active"
			res.recordingSHA256 = meta.Session.RecordingSHA256
			recName := ""
			var recRaw []byte
			rawCast, hasCast := entries["recording.cast"]
			rawGuac, hasGuac := entries["recording.guac"]
			if hasCast && hasGuac {
				fail("bundle contains both recording.cast and recording.guac; expected at most one recording file")
			} else if hasCast {
				recName, recRaw = "recording.cast", rawCast
			} else if hasGuac {
				recName, recRaw = "recording.guac", rawGuac
			}
			if recName != "" {
				res.RecordingIncluded = true
				if !meta.RecordingFileIncluded {
					fail(fmt.Sprintf("%s is present in bundle but session-metadata.json declares recording_file_included=false", recName))
				}
				recSum := sha256.Sum256(recRaw)
				recHex := hex.EncodeToString(recSum[:])
				if res.SessionOpen {
					// It has no hash yet. The event about the export has the one of this file.
				} else if meta.Session.RecordingSHA256 == "" || subtle.ConstantTimeCompare([]byte(recHex), []byte(strings.ToLower(meta.Session.RecordingSHA256))) != 1 {
					fail(fmt.Sprintf("%s SHA-256 (%s) does not match session.recording_sha256 (%s)", recName, recHex, meta.Session.RecordingSHA256))
				} else {
					res.RecordingMatchesMeta = true
				}
			} else if meta.RecordingFileIncluded {
				fail("session-metadata.json declares recording_file_included=true but recording.cast / recording.guac is missing")
			}
		}
	}

	// 4. Cryptographically verify every audit event inside audit-events.jsonl (even if manifest was forged!).
	auditRaw, hasAudit := entries["audit-events.jsonl"]
	if !hasAudit {
		fail("missing audit-events.jsonl")
	} else {
		ver, err := audit.VerifyEventSubsetJSONL(bytes.NewReader(auditRaw), hmacKey)
		if err != nil {
			fail(fmt.Sprintf("parse audit-events.jsonl: %v", err))
		} else if !ver.Valid {
			fail(fmt.Sprintf("audit-events.jsonl cryptographic verification failed at seq %d: %s", ver.BrokenAtSeq, ver.Error))
		} else {
			res.AuditEventsVerified = ver.TotalEvents
			for _, problem := range checkAgainstEvents(entries) {
				fail(problem)
			}
		}
	}

	return res
}

// checkSeparateRecording compares a recording with the hash that is in the bundle, and in its signed audit events.
func checkSeparateRecording(path, want string) error {
	r, err := recfile.Open(path, nil)
	if errors.Is(err, recfile.ErrNoKey) {
		return errors.New("the recording is encrypted. Download it in the console, and check that file")
	}
	ok, actual, err := sshproxy.VerifyRecording(r, err, want)
	if err != nil {
		return fmt.Errorf("read the recording: %w", err)
	}
	if !ok {
		return fmt.Errorf("%s is not the recording of this session: its SHA-256 is %s, and the audit log has %s", path, actual, cmp.Or(want, "none"))
	}
	return nil
}
