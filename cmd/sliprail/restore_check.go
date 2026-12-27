package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// RestoreCheckOptions configures a read-only disaster-recovery verification drill.
type RestoreCheckOptions struct {
	DBPath          string
	RecordingsDir   string
	VaultKey        []byte
	HMACKey         []byte
	RequireVaultKey bool
}

// RestoreCheckReport summarises every recoverability check run against a Sliprail backup.
type RestoreCheckReport struct {
	Valid               bool                         `json:"valid"`
	DBPath              string                       `json:"db_path"`
	SQLiteIntegrityOK   bool                         `json:"sqlite_integrity_ok"`
	SchemaVersion       int                          `json:"schema_version"`
	TargetsCount        int                          `json:"targets_count"`
	UsersCount          int                          `json:"users_count"`
	CredentialsCount    int                          `json:"credentials_count"`
	SessionsCount       int                          `json:"sessions_count"`
	Audit               audit.VerificationResult     `json:"audit"`
	VaultChecked        bool                         `json:"vault_checked"`
	VaultDecryption     broker.VaultDecryptionReport `json:"vault_decryption,omitempty"`
	RecordingsChecked   int                          `json:"recordings_checked"`
	RecordingsVerified  int                          `json:"recordings_verified"`
	RecordingsMissing   int                          `json:"recordings_missing"`
	RecordingsCorrupted int                          `json:"recordings_corrupted"`
	RecordingsLocked    int                          `json:"recordings_locked"` // encrypted, and there was no vault key to check them with
	Errors              []string                     `json:"errors,omitempty"`
	VerifiedAt          string                       `json:"verified_at"`
}

func runRestoreCheck(args []string) int {
	fs := flag.NewFlagSet("restore-check", flag.ContinueOnError)
	dbPath := fs.String("db", "", "Path to Sliprail SQLite backup or database file to verify read-only")
	recordingsDir := fs.String("recordings-dir", "", "Optional path to backed-up session recordings directory to SHA-256 verify")
	vaultKeyEnv := fs.String("vault-key-env", "SLIPRAIL_VAULT_KEY", "Environment variable holding base64 32-byte vault master key")
	vaultKeyFile := fs.String("vault-key-file", "", "Optional path to 0600 file containing base64 32-byte vault master key")
	requireVault := fs.Bool("require-vault-key", false, "Fail if no vault master key is provided for decryption verification")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 audit HMAC key")
	asJSON := fs.Bool("json", false, "Output restore-check report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		return 2
	}

	vaultKey, err := readVaultKey(*vaultKeyFile, *vaultKeyEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer vault.ZeroBytes(vaultKey)

	var hmacKey []byte
	if envName := strings.TrimSpace(*hmacEnv); envName != "" {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			decoded, err := decodeBase64Flexible(raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "invalid base64 HMAC key in %s: %v\n", envName, err)
				return 2
			}
			hmacKey = decoded
			defer vault.ZeroBytes(hmacKey)
		}
	}

	rep := RunRestoreCheck(context.Background(), RestoreCheckOptions{
		DBPath:          strings.TrimSpace(*dbPath),
		RecordingsDir:   strings.TrimSpace(*recordingsDir),
		VaultKey:        vaultKey,
		HMACKey:         hmacKey,
		RequireVaultKey: *requireVault,
	})

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else if rep.Valid {
		fmt.Printf("OK: this backup can be restored: %s\n", rep.DBPath)
		fmt.Printf("It has %s, %s, %s and %s, and an intact audit log with %s. %s\n", count(rep.TargetsCount, "target"), count(rep.UsersCount, "account"),
			count(rep.CredentialsCount, "credential"), count(rep.SessionsCount, "session"), count(rep.Audit.TotalEvents, "event"), signatures(rep.Audit.HMACChecked))
		if rep.VaultChecked {
			fmt.Println("The vault key opens every stored secret.")
		} else {
			fmt.Println("The vault key was not checked. Without the right one, nobody can use the stored credentials. Set SLIPRAIL_VAULT_KEY to check it.")
		}
		switch {
		case strings.TrimSpace(*recordingsDir) == "":
			fmt.Println("The recordings were not checked. Use --recordings-dir for that.")
		case rep.RecordingsVerified == 0:
			fmt.Println("It has no recordings yet.")
		case rep.RecordingsVerified == 1:
			fmt.Println("The only recording is there, and it has not changed.")
		default:
			fmt.Printf("All %d recordings are there, and none has changed.\n", rep.RecordingsVerified)
		}
	} else {
		fmt.Fprintf(os.Stderr, "FAILED: this backup is not complete, or it is damaged: %s\n", rep.DBPath)
		for _, e := range rep.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}

	if !rep.Valid {
		return 1
	}
	return 0
}

// RunRestoreCheck executes a read-only recoverability drill against a Sliprail SQLite database backup.
func RunRestoreCheck(ctx context.Context, opts RestoreCheckOptions) RestoreCheckReport {
	rep := RestoreCheckReport{
		DBPath:     opts.DBPath,
		VerifiedAt: store.FormatTime(store.NowUTC()),
	}

	cleanDBPath := strings.TrimSpace(opts.DBPath)
	if cleanDBPath != "" && cleanDBPath != ":memory:" && !strings.HasPrefix(cleanDBPath, "file:") {
		if fi, lErr := os.Lstat(cleanDBPath); lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				rep.Errors = append(rep.Errors, cleanDBPath+" is a link or a folder, not a file")
				return rep
			}
		}
	}

	st, err := store.OpenReadOnly(opts.DBPath)
	if err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the database cannot be opened: %v", err))
		return rep
	}
	defer st.Close()

	db := st.DB()

	// 1. SQLite PRAGMA integrity_check and schema inventory metadata.
	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the database could not be checked: %v", err))
	} else if strings.EqualFold(strings.TrimSpace(integrity), "ok") {
		rep.SQLiteIntegrityOK = true
	} else {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the database is damaged: %s", integrity))
	}

	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&rep.SchemaVersion); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("this is not a database of Sliprail: %v", err))
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets`).Scan(&rep.TargetsCount); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the targets cannot be read: %v", err))
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&rep.UsersCount); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the accounts cannot be read: %v", err))
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials`).Scan(&rep.CredentialsCount); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the credentials cannot be read: %v", err))
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pam_sessions`).Scan(&rep.SessionsCount); err != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the sessions cannot be read: %v", err))
	}

	// 2. Cryptographic tamper-evident audit chain verification.
	auditRes, auditErr := audit.NewLogger(st, opts.HMACKey).VerifyChain(ctx)
	rep.Audit = auditRes
	if auditErr != nil {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the audit log could not be checked: %v", auditErr))
	} else if !auditRes.Valid {
		rep.Errors = append(rep.Errors, fmt.Sprintf("the audit log is not intact. The first problem is at event %d: %s", auditRes.BrokenAtSeq, auditRes.Error))
	}

	// 3. Cryptographic AES-256-GCM vault decryption drill (local credentials, SSH User CA, TOTP secrets).
	if len(opts.VaultKey) > 0 {
		decRep, decErr := broker.VerifyVaultDecryption(ctx, st, opts.VaultKey)
		rep.VaultChecked = true
		rep.VaultDecryption = decRep
		if decErr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("the vault key does not open every stored secret: %v", decErr))
		}
	} else if opts.RequireVaultKey {
		rep.Errors = append(rep.Errors, "there is no vault key to check, but --require-vault-key asks for one. Set SLIPRAIL_VAULT_KEY, or use --vault-key-file")
	}

	// 4. Optional backed-up session recording SHA-256 cross-check.
	if recDir := strings.TrimSpace(opts.RecordingsDir); recDir != "" {
		if dirInfo, statErr := os.Lstat(recDir); statErr != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
			rep.Errors = append(rep.Errors, fmt.Sprintf("there is no recordings folder at %s", recDir))
		} else if rows, qErr := db.QueryContext(ctx, `
			SELECT id, recording_path, recording_sha256, `+recordingKeyColumn(rep.SchemaVersion)+`
			FROM pam_sessions
			WHERE recording_sha256 != '' AND recording_path != ''
			ORDER BY started_at ASC`); qErr != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("the list of recordings cannot be read: %v", qErr))
		} else {
			defer rows.Close()
			for rows.Next() {
				var sesID, recPath, recSHA, recKey string
				if scanErr := rows.Scan(&sesID, &recPath, &recSHA, &recKey); scanErr != nil {
					rep.Errors = append(rep.Errors, fmt.Sprintf("an entry in the list of recordings cannot be read: %v", scanErr))
					continue
				}
				rep.RecordingsChecked++
				baseName := filepath.Base(recPath)
				if baseName == "" || baseName == "." || baseName == ".." {
					rep.RecordingsCorrupted++
					rep.Errors = append(rep.Errors, fmt.Sprintf("session %s: its recording has no usable name: %q", sesID, recPath))
					continue
				}
				candidate := filepath.Join(recDir, baseName)
				fi, lstatErr := os.Lstat(candidate)
				if os.IsNotExist(lstatErr) {
					rep.RecordingsMissing++
					rep.Errors = append(rep.Errors, fmt.Sprintf("session %s: its recording is missing: %s", sesID, baseName))
					continue
				}
				if lstatErr != nil {
					rep.RecordingsCorrupted++
					rep.Errors = append(rep.Errors, fmt.Sprintf("session %s: its recording cannot be read: %v", sesID, lstatErr))
					continue
				}
				if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
					rep.RecordingsCorrupted++
					rep.Errors = append(rep.Errors, fmt.Sprintf("session %s: its recording is a link or a folder, not a file: %s", sesID, baseName))
					continue
				}
				if recKey != "" && len(opts.VaultKey) == 0 {
					rep.RecordingsLocked++
					continue
				}
				recording, openErr := openSealedRecording(candidate, sesID, recKey, opts.VaultKey)
				ok, actual, vErr := sshproxy.VerifyRecording(recording, openErr, recSHA)
				if vErr != nil || !ok {
					rep.RecordingsCorrupted++
					problem := fmt.Sprintf("session %s: its recording has changed. Its SHA-256 should be %s, but is %s", sesID, recSHA, actual)
					if vErr != nil {
						problem = fmt.Sprintf("session %s: its recording cannot be read: %v", sesID, vErr)
					}
					rep.Errors = append(rep.Errors, problem)
					continue
				}
				rep.RecordingsVerified++
			}
			if err := rows.Err(); err != nil {
				rep.Errors = append(rep.Errors, fmt.Sprintf("the list of recordings cannot be read to its end: %v", err))
			}
			if rep.RecordingsLocked > 0 {
				rep.Errors = append(rep.Errors, fmt.Sprintf("%d recordings are encrypted, so checking them needs the vault key. Set SLIPRAIL_VAULT_KEY, or use --vault-key-file", rep.RecordingsLocked))
			}
		}
	}

	rep.Valid = len(rep.Errors) == 0
	return rep
}

func decodeBase64Key32(raw string) ([]byte, error) {
	decoded, err := decodeBase64Flexible(raw)
	if err != nil {
		return nil, err
	}
	if len(decoded) != 32 {
		vault.ZeroBytes(decoded)
		return nil, fmt.Errorf("expected 32 bytes, got %d bytes", len(decoded))
	}
	return decoded, nil
}

func decodeBase64Key32Bytes(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("must be base64 encoded: empty key")
	}
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(trimmed)))
	n, err := base64.StdEncoding.Decode(buf, trimmed)
	if err != nil {
		vault.ZeroBytes(buf)
		buf = make([]byte, base64.RawStdEncoding.DecodedLen(len(trimmed)))
		n, err = base64.RawStdEncoding.Decode(buf, trimmed)
		if err != nil {
			vault.ZeroBytes(buf)
			return nil, fmt.Errorf("must be base64 encoded: %w", err)
		}
	}
	if n != 32 {
		vault.ZeroBytes(buf)
		return nil, fmt.Errorf("expected 32 bytes, got %d bytes", n)
	}
	out := make([]byte, 32)
	copy(out, buf[:32])
	vault.ZeroBytes(buf)
	return out, nil
}
