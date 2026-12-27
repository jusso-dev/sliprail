package broker

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// RotateMasterKey atomically re-encrypts every local AES-256-GCM credential in SQLite
// from oldKey to newKey with fresh nonces, rolling back completely if any row fails verification.
func RotateMasterKey(ctx context.Context, st *store.Store, auditLog *audit.Logger, oldKey, newKey []byte) (int, error) {
	if st == nil {
		return 0, errors.New("store is required")
	}
	if len(oldKey) != 32 || len(newKey) != 32 {
		return 0, errors.New("both old and new vault keys must be exactly 32 bytes")
	}
	if bytes.Equal(oldKey, newKey) {
		return 0, errors.New("new vault key must differ from the current vault key")
	}

	oldCipher, err := vault.NewCipher(oldKey)
	if err != nil {
		return 0, fmt.Errorf("init old cipher: %w", err)
	}
	newCipher, err := vault.NewCipher(newKey)
	if err != nil {
		return 0, fmt.Errorf("init new cipher: %w", err)
	}

	db := st.DB()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin master key rotation tx: %w", err)
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT id, kind, ciphertext, nonce
		FROM credentials
		WHERE provider = 'local'
		ORDER BY id ASC`)
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("query local credentials: %w", err)
	}

	type rawCred struct {
		id         string
		kind       CredentialKind
		ciphertext []byte
		nonce      []byte
	}
	var items []rawCred
	for rows.Next() {
		var item rawCred
		var kindStr string
		if scanErr := rows.Scan(&item.id, &kindStr, &item.ciphertext, &item.nonce); scanErr != nil {
			rows.Close()
			_ = tx.Rollback()
			return 0, fmt.Errorf("scan credential: %w", scanErr)
		}
		item.kind = CredentialKind(kindStr)
		items = append(items, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		_ = tx.Rollback()
		return 0, err
	}

	for _, item := range items {
		aad := credentialAAD(item.id, item.kind)
		plain, openErr := oldCipher.Open(aad, item.ciphertext, item.nonce)
		if openErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("decrypt credential %s with old key: %w", item.id, openErr)
		}

		newCT, newNonce, sealErr := newCipher.Seal(aad, plain)
		if sealErr != nil {
			vault.ZeroBytes(plain)
			_ = tx.Rollback()
			return 0, fmt.Errorf("re-seal credential %s with new key: %w", item.id, sealErr)
		}

		// Verify round-trip decryption under the new key before persisting.
		verifyPlain, verifyErr := newCipher.Open(aad, newCT, newNonce)
		match := verifyErr == nil && bytes.Equal(plain, verifyPlain)
		vault.ZeroBytes(plain)
		vault.ZeroBytes(verifyPlain)
		if !match {
			_ = tx.Rollback()
			return 0, fmt.Errorf("round-trip verification failed for credential %s", item.id)
		}

		// Preserve credentials.rotated_at: re-encrypting envelopes under a new outer master key
		// does not rotate the underlying SSH key or RDP password deployed on target hosts.
		if _, updErr := tx.ExecContext(ctx, `
			UPDATE credentials SET ciphertext = ?, nonce = ? WHERE id = ?`,
			newCT, newNonce, item.id,
		); updErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("update rotated credential %s: %w", item.id, updErr)
		}
	}

	// Re-encrypt the SSH User CA private key atomically in the same transaction if initialised.
	caRotated := 0
	var caCT, caNonce []byte
	caErr := tx.QueryRowContext(ctx, `SELECT ciphertext, nonce FROM ssh_ca_keys WHERE id = ?`, sshUserCAID).Scan(&caCT, &caNonce)
	if caErr != nil && !errors.Is(caErr, sql.ErrNoRows) {
		_ = tx.Rollback()
		return 0, fmt.Errorf("query ssh user ca key: %w", caErr)
	}
	if caErr == nil {
		caPlain, openErr := oldCipher.Open([]byte(sshUserCAAAD), caCT, caNonce)
		if openErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("decrypt ssh user ca key with old master key: %w", openErr)
		}
		newCACT, newCANonce, sealErr := newCipher.Seal([]byte(sshUserCAAAD), caPlain)
		if sealErr != nil {
			vault.ZeroBytes(caPlain)
			_ = tx.Rollback()
			return 0, fmt.Errorf("re-seal ssh user ca key with new master key: %w", sealErr)
		}
		verifyCA, verifyErr := newCipher.Open([]byte(sshUserCAAAD), newCACT, newCANonce)
		match := verifyErr == nil && bytes.Equal(caPlain, verifyCA)
		vault.ZeroBytes(caPlain)
		vault.ZeroBytes(verifyCA)
		if !match {
			_ = tx.Rollback()
			return 0, errors.New("round-trip verification failed for ssh user ca key")
		}
		// Preserve ssh_ca_keys.rotated_at: outer vault master key re-encryption does not rotate the CA keypair.
		if _, updErr := tx.ExecContext(ctx, `
			UPDATE ssh_ca_keys SET ciphertext = ?, nonce = ? WHERE id = ?`,
			newCACT, newCANonce, sshUserCAID,
		); updErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("update rotated ssh user ca key: %w", updErr)
		}
		caRotated = 1
	}

	// Re-encrypt any user TOTP MFA secrets stored in SQLite atomically in the same transaction.
	totpRotated := 0
	type rawTOTP struct {
		userID string
		ct     []byte
		nonce  []byte
	}
	var totpRows []rawTOTP
	uRows, uErr := tx.QueryContext(ctx, `SELECT id, totp_secret_ct, totp_secret_nonce FROM users WHERE totp_secret_ct IS NOT NULL AND totp_secret_nonce IS NOT NULL ORDER BY id ASC`)
	if uErr != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("query user totp secrets: %w", uErr)
	}
	for uRows.Next() {
		var r rawTOTP
		if scanErr := uRows.Scan(&r.userID, &r.ct, &r.nonce); scanErr != nil {
			uRows.Close()
			_ = tx.Rollback()
			return 0, fmt.Errorf("scan user totp secret: %w", scanErr)
		}
		if len(r.ct) > 0 && len(r.nonce) > 0 {
			totpRows = append(totpRows, r)
		}
	}
	uRowsErr := uRows.Err()
	uRows.Close()
	if uRowsErr != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("iterate user totp secrets: %w", uRowsErr)
	}
	for _, r := range totpRows {
		aad := []byte("sliprail:user_totp:" + r.userID)
		plain, openErr := oldCipher.Open(aad, r.ct, r.nonce)
		if openErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("decrypt totp secret for user %s with old key: %w", r.userID, openErr)
		}
		newCT, newNonce, sealErr := newCipher.Seal(aad, plain)
		if sealErr != nil {
			vault.ZeroBytes(plain)
			_ = tx.Rollback()
			return 0, fmt.Errorf("re-seal totp secret for user %s with new key: %w", r.userID, sealErr)
		}
		verifyPlain, verifyErr := newCipher.Open(aad, newCT, newNonce)
		match := verifyErr == nil && bytes.Equal(plain, verifyPlain)
		vault.ZeroBytes(plain)
		vault.ZeroBytes(verifyPlain)
		if !match {
			_ = tx.Rollback()
			return 0, fmt.Errorf("round-trip verification failed for user %s totp secret", r.userID)
		}
		if _, updErr := tx.ExecContext(ctx, `UPDATE users SET totp_secret_ct = ?, totp_secret_nonce = ? WHERE id = ?`, newCT, newNonce, r.userID); updErr != nil {
			_ = tx.Rollback()
			return 0, fmt.Errorf("update rotated totp secret for user %s: %w", r.userID, updErr)
		}
		totpRotated++
	}

	recordings, err := resealRecordingKeys(ctx, tx, oldKey, newKey)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit master key rotation: %w", err)
	}

	if auditLog != nil {
		_, _ = auditLog.Record(ctx, audit.Entry{
			Action:     "vault.master_key_rotated",
			Outcome:    "success",
			Severity:   "high",
			ActorEmail: "cli:rotate-vault-key",
			ActorRole:  "system",
			Details: map[string]any{
				"credentials_reencrypted":  len(items),
				"ssh_ca_reencrypted":       caRotated == 1,
				"totp_secrets_reencrypted": totpRotated,
				"recording_keys_resealed":  recordings,
			},
		})
	}
	return len(items), nil
}

// VaultDecryptionReport summarises a read-only disaster-recovery decryption verification drill.
type VaultDecryptionReport struct {
	LocalCredentialsChecked int  `json:"local_credentials_checked"`
	SSHCAChecked            bool `json:"ssh_ca_checked"`
	TOTPSecretsChecked      int  `json:"totp_secrets_checked"`
}

// ErrVaultKeyMismatch means that the vault key opens none of the stored secrets.
var ErrVaultKeyMismatch = errors.New("the vault key does not open the stored credentials; set SLIPRAIL_VAULT_KEY to the key that this database was created with, or restore the vault.key file that belongs to it")

// CheckVaultKey is called when the server starts. With the wrong key every connection would fail, and new
// secrets would be stored under a second key.
func CheckVaultKey(ctx context.Context, st *store.Store, vaultKey []byte) error {
	return CheckVaultKeyIn(ctx, st.DB(), vaultKey)
}

// Querier is a database, or a connection with a change that is not finished yet.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// CheckVaultKeyIn is CheckVaultKey for a change that must not be made if somebody has changed the vault key meanwhile.
func CheckVaultKeyIn(ctx context.Context, db Querier, vaultKey []byte) error {
	cipher, err := vault.NewCipher(vaultKey)
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT 'sliprail:user_totp:' || id, '', totp_secret_ct, totp_secret_nonce FROM users WHERE length(totp_secret_ct) > 0
		UNION ALL SELECT ?, '', ciphertext, nonce FROM ssh_ca_keys WHERE id = ?
		UNION ALL SELECT id, kind, ciphertext, nonce FROM credentials WHERE provider = 'local'`, sshUserCAAAD, sshUserCAID)
	if err != nil {
		return fmt.Errorf("read stored secrets: %w", err)
	}
	defer rows.Close()
	stored := false
	for rows.Next() {
		var name, kind string
		var sealed, nonce []byte
		if err := rows.Scan(&name, &kind, &sealed, &nonce); err != nil {
			return fmt.Errorf("read stored secrets: %w", err)
		}
		aad := []byte(name)
		if kind != "" {
			aad = credentialAAD(name, CredentialKind(kind))
		}
		plain, openErr := cipher.Open(aad, sealed, nonce)
		vault.ZeroBytes(plain)
		if openErr == nil {
			return nil // one is enough; a damaged entry must not stop the others from being used
		}
		stored = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read stored secrets: %w", err)
	}
	rows.Close()
	if stored {
		return ErrVaultKeyMismatch
	}
	return checkRecordingKeys(ctx, db, vaultKey, 20)
}

// checkRecordingKeys opens the keys of the latest recordings. An installation without local credentials has nothing else that is
// sealed with the vault key.
func checkRecordingKeys(ctx context.Context, db Querier, vaultKey []byte, limit int) error {
	keys, err := recfile.NewKeys(vaultKey)
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT id, recording_key FROM pam_sessions WHERE recording_key != '' ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil // a backup from an earlier version
	}
	defer rows.Close()
	sealed := false
	for rows.Next() {
		var session, key string
		if err := rows.Scan(&session, &key); err != nil {
			return fmt.Errorf("read the keys of recordings: %w", err)
		}
		opened, err := keys.Open(session, key)
		vault.ZeroBytes(opened)
		if err == nil {
			return nil
		}
		sealed = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if sealed {
		return ErrVaultKeyMismatch
	}
	return nil
}

// VerifyVaultDecryption performs a strictly read-only AES-256-GCM decryption and AAD authentication
// check across every local vaulted credential, SSH User CA private key, and user TOTP MFA secret
// stored in st. Every decrypted buffer is zeroed immediately in memory and never returned.
func VerifyVaultDecryption(ctx context.Context, st *store.Store, vaultKey []byte) (VaultDecryptionReport, error) {
	if st == nil {
		return VaultDecryptionReport{}, errors.New("store is required")
	}
	if len(vaultKey) != 32 {
		return VaultDecryptionReport{}, errors.New("vault key must be exactly 32 bytes")
	}
	cipher, err := vault.NewCipher(vaultKey)
	if err != nil {
		return VaultDecryptionReport{}, fmt.Errorf("init vault cipher: %w", err)
	}

	db := st.DB()
	var rep VaultDecryptionReport

	rows, err := db.QueryContext(ctx, `
		SELECT id, kind, ciphertext, nonce
		FROM credentials
		WHERE provider = 'local'
		ORDER BY id ASC`)
	if err != nil {
		return rep, fmt.Errorf("query local credentials: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, kindStr string
		var ct, nonce []byte
		if scanErr := rows.Scan(&id, &kindStr, &ct, &nonce); scanErr != nil {
			return rep, fmt.Errorf("scan credential: %w", scanErr)
		}
		plain, openErr := cipher.Open(credentialAAD(id, CredentialKind(kindStr)), ct, nonce)
		vault.ZeroBytes(plain)
		if openErr != nil {
			return rep, fmt.Errorf("decrypt local credential %s failed: %w", id, openErr)
		}
		rep.LocalCredentialsChecked++
	}
	if err := rows.Err(); err != nil {
		return rep, err
	}

	var caCT, caNonce []byte
	caErr := db.QueryRowContext(ctx, `SELECT ciphertext, nonce FROM ssh_ca_keys WHERE id = ?`, sshUserCAID).Scan(&caCT, &caNonce)
	if caErr != nil && !errors.Is(caErr, sql.ErrNoRows) {
		return rep, fmt.Errorf("query ssh user ca key: %w", caErr)
	}
	if caErr == nil {
		caPlain, openErr := cipher.Open([]byte(sshUserCAAAD), caCT, caNonce)
		vault.ZeroBytes(caPlain)
		if openErr != nil {
			return rep, fmt.Errorf("decrypt ssh user ca key failed: %w", openErr)
		}
		rep.SSHCAChecked = true
	}

	uRows, uErr := db.QueryContext(ctx, `SELECT id, totp_secret_ct, totp_secret_nonce FROM users WHERE totp_secret_ct IS NOT NULL AND totp_secret_nonce IS NOT NULL ORDER BY id ASC`)
	if uErr != nil {
		return rep, fmt.Errorf("query user totp secrets: %w", uErr)
	}
	defer uRows.Close()
	for uRows.Next() {
		var uid string
		var ct, nonce []byte
		if scanErr := uRows.Scan(&uid, &ct, &nonce); scanErr != nil {
			return rep, fmt.Errorf("scan user totp secret: %w", scanErr)
		}
		if len(ct) == 0 || len(nonce) == 0 {
			continue
		}
		plain, openErr := cipher.Open([]byte("sliprail:user_totp:"+uid), ct, nonce)
		vault.ZeroBytes(plain)
		if openErr != nil {
			return rep, fmt.Errorf("decrypt totp secret for user %s failed: %w", uid, openErr)
		}
		rep.TOTPSecretsChecked++
	}
	if err := uRows.Err(); err != nil {
		return rep, err
	}
	uRows.Close()

	return rep, checkRecordingKeys(ctx, st.DB(), vaultKey, 20)
}

// resealRecordingKeys seals the key of each encrypted recording with the new vault key. The recordings do not change.
func resealRecordingKeys(ctx context.Context, tx *sql.Tx, oldKey, newKey []byte) (count int, err error) {
	from, err := recfile.NewKeys(oldKey)
	if err != nil {
		return 0, err
	}
	to, err := recfile.NewKeys(newKey)
	if err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, recording_key FROM pam_sessions WHERE recording_key != ''`)
	if err != nil {
		return 0, fmt.Errorf("find the keys of recordings: %w", err)
	}
	defer rows.Close()
	sealed := map[string]string{}
	for rows.Next() {
		var session, key string
		if err := rows.Scan(&session, &key); err != nil {
			return 0, fmt.Errorf("find the keys of recordings: %w", err)
		}
		if sealed[session], err = from.Reseal(to, session, key); err != nil {
			return 0, fmt.Errorf("recording of session %s: %w", session, err)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("find the keys of recordings: %w", err)
	}
	rows.Close()
	for session, key := range sealed {
		if _, err := tx.ExecContext(ctx, `UPDATE pam_sessions SET recording_key = ? WHERE id = ?`, key, session); err != nil {
			return 0, fmt.Errorf("recording of session %s: %w", session, err)
		}
	}
	return len(sealed), nil
}
