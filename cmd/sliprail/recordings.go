package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// readVaultKey reads the vault key from a file, or else from a variable. It returns nil if there is neither.
func readVaultKey(file, variable string) ([]byte, error) {
	if file = strings.TrimSpace(file); file != "" {
		raw, err := readBoundedRegularInputFile(file, 4096)
		if err != nil {
			return nil, fmt.Errorf("read --vault-key-file: %w", err)
		}
		defer vault.ZeroBytes(raw)
		key, err := decodeBase64Key32Bytes(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid vault key in %s: %w", file, err)
		}
		return key, nil
	}
	raw := strings.TrimSpace(os.Getenv(strings.TrimSpace(variable)))
	if raw == "" {
		return nil, nil
	}
	key, err := decodeBase64Key32(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid vault key in %s: %w", variable, err)
	}
	return key, nil
}

// recordingKeyColumn is what to read the key of a recording from. Backups from earlier versions do not have it.
func recordingKeyColumn(schemaVersion int) string {
	if schemaVersion >= 24 {
		return "recording_key"
	}
	return "''"
}

// openSealedRecording opens a recording with its key from the database, or one that is not encrypted.
func openSealedRecording(path, session, sealed string, vaultKey []byte) (*recfile.Reader, error) {
	if sealed == "" {
		return recfile.Open(path, nil)
	}
	if len(vaultKey) == 0 {
		return nil, errors.New("the recording is encrypted, so this needs the vault key")
	}
	keys, err := recfile.NewKeys(vaultKey)
	if err != nil {
		return nil, err
	}
	key, err := keys.Open(session, sealed)
	if err != nil {
		return nil, err
	}
	return recfile.Open(path, key)
}

// openRecordingFile opens a recording by its name. If it is encrypted, its key is in the database.
func openRecordingFile(path, dbPath string, vaultKey []byte) (*recfile.Reader, error) {
	r, err := recfile.Open(path, nil)
	if !errors.Is(err, recfile.ErrNoKey) {
		return r, err
	}
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("the recording is encrypted, so this needs --db with the database that has its key")
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	name := filepath.Base(path)
	session := strings.TrimSuffix(name, filepath.Ext(name))
	if copied, ok := strings.CutSuffix(session, ".sealed"); ok {
		session = strings.TrimSuffix(copied, filepath.Ext(copied))
	}
	var sealed string
	if err := st.DB().QueryRow(`SELECT recording_key FROM pam_sessions WHERE id = ?`, session).Scan(&sealed); err != nil || sealed == "" {
		return nil, fmt.Errorf("the database has no key for the recording of session %s", session)
	}
	return openSealedRecording(path, session, sealed, vaultKey)
}

// runEncryptRecordings encrypts the recordings from versions that did not do that yet.
func runEncryptRecordings(args []string) int {
	fs := flag.NewFlagSet("encrypt-recordings", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to the database")
	recordingsDir := fs.String("recordings-dir", os.Getenv("SLIPRAIL_RECORDINGS_DIR"), "Folder with the recordings (default: the folder recordings beside the database). Nothing outside it is touched")
	vaultKeyEnv := fs.String("vault-key-env", "SLIPRAIL_VAULT_KEY", "Environment variable with the vault key")
	vaultKeyFile := fs.String("vault-key-file", "", "File with the vault key, instead of the variable")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		return 2
	}
	vaultKey, err := readVaultKey(*vaultKeyFile, *vaultKeyEnv)
	if err != nil || vaultKey == nil {
		fmt.Fprintln(os.Stderr, errors.Join(err, errors.New("this needs the vault key of the server")))
		return 2
	}
	defer vault.ZeroBytes(vaultKey)
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database: %v\n", err)
		return 1
	}
	defer st.Close()
	if err := broker.CheckVaultKey(context.Background(), st, vaultKey); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	svc := pam.NewService(st, audit.NewLogger(st, nil), false, vaultKey)
	svc.EncryptRecordings(true)
	if strings.TrimSpace(*recordingsDir) == "" {
		*recordingsDir = filepath.Join(filepath.Dir(*dbPath), "recordings")
	}
	svc.SetRecordingsDir(*recordingsDir)
	encrypted, failed := 0, 0
	err = svc.EncryptEarlierRecordings(context.Background(), func(session string, err error) {
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "session %s: %v\n", session, err)
			return
		}
		encrypted++
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "encrypt recordings: %v\n", err)
		return 1
	}
	fmt.Printf("%d recordings encrypted, %d left as they are because of a problem\n", encrypted, failed)
	if failed > 0 {
		return 1
	}
	return 0
}
