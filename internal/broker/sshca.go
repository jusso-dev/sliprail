package broker

import (
	"context"
	"crypto"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	sshUserCAID  = "user_ca"
	sshUserCAAAD = "sliprail:ssh_ca:user_ca"
)

// ErrSSHCANotInitialised is returned when ephemeral SSH certificate issuance is requested before CA setup.
var ErrSSHCANotInitialised = errors.New("SSH certificates are not initialised; turn them on in Credentials first")

// SSHCAPublicInfo exposes non-secret public key metadata and sshd_config setup instructions for Sliprail's SSH User CA.
type SSHCAPublicInfo struct {
	Initialised       bool   `json:"initialised"`
	PublicKey         string `json:"public_key,omitempty"`
	Fingerprint       string `json:"fingerprint,omitempty"`
	Algorithm         string `json:"algorithm,omitempty"`
	CertsIssued       int64  `json:"certs_issued"`
	CreatedAt         string `json:"created_at,omitempty"`
	RotatedAt         string `json:"rotated_at,omitempty"`
	SSHDConfigSnippet string `json:"sshd_config_snippet,omitempty"`
}

// IssuedSSHCert carries an ephemeral in-memory certificate signer and its audit metadata.
// Callers MUST invoke Wipe() once the upstream SSH handshake completes to zero the ephemeral private key.
type IssuedSSHCert struct {
	Signer        ssh.Signer
	Serial        uint64
	KeyID         string
	Principal     string
	ValidBefore   string
	CAFingerprint string
	privateKey    crypto.Signer
}

// Wipe zeros the ephemeral Ed25519 private key in memory and detaches the signer.
func (c *IssuedSSHCert) Wipe() {
	if c == nil {
		return
	}
	vault.WipeParsedPrivateKey(c.privateKey)
	c.privateKey = nil
	c.Signer = nil
}

// IssuedSSHCertRecord is a non-secret audit ledger summary of a minted ephemeral SSH certificate.
type IssuedSSHCertRecord struct {
	Serial        int64  `json:"serial"`
	KeyID         string `json:"key_id"`
	Principal     string `json:"principal"`
	ActorEmail    string `json:"actor_email"`
	TargetID      string `json:"target_id,omitempty"`
	TargetName    string `json:"target_name,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	GrantID       string `json:"grant_id,omitempty"`
	ClientIP      string `json:"client_ip,omitempty"`
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
	IssuedAt      string `json:"issued_at"`
	ValidBefore   string `json:"valid_before"`
	Active        bool   `json:"active"`
	Revoked       bool   `json:"revoked"`
}

// RevokedSSHCertRecord captures a revoked ephemeral SSH User CA certificate serial for OpenSSH KRL generation.
type RevokedSSHCertRecord struct {
	Serial    int64  `json:"serial"`
	KeyID     string `json:"key_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RevokedBy string `json:"revoked_by"`
	RevokedAt string `json:"revoked_at"`
}

// ListIssuedSSHCerts returns recently minted ephemeral OpenSSH User CA certificates from the
// tamper-evident audit ledger (newest first), including live active/expired status.
func (b *Broker) ListIssuedSSHCerts(ctx context.Context, limit int) ([]IssuedSSHCertRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	revokedSet := make(map[int64]bool)
	rRows, rErr := b.db.QueryContext(ctx, `SELECT serial FROM ssh_ca_revocations`)
	if rErr != nil {
		return nil, fmt.Errorf("list ssh certificate revocations: %w", rErr)
	}
	for rRows.Next() {
		var s int64
		if scanErr := rRows.Scan(&s); scanErr != nil {
			rRows.Close()
			return nil, fmt.Errorf("scan ssh certificate revocation: %w", scanErr)
		}
		revokedSet[s] = true
	}
	rRowsErr := rRows.Err()
	rRows.Close()
	if rRowsErr != nil {
		return nil, fmt.Errorf("iterate ssh certificate revocations: %w", rRowsErr)
	}

	rows, err := b.db.QueryContext(ctx, `
		SELECT timestamp, actor_email, target_id, target_name, session_id, grant_id, client_ip, details_json
		FROM audit_events
		WHERE action = 'ssh_ca.cert_issued'
		ORDER BY seq DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list issued ssh certificates: %w", err)
	}
	defer rows.Close()

	now := store.NowUTC()
	out := make([]IssuedSSHCertRecord, 0)
	for rows.Next() {
		var rec IssuedSSHCertRecord
		var detailsRaw string
		if err := rows.Scan(
			&rec.IssuedAt,
			&rec.ActorEmail,
			&rec.TargetID,
			&rec.TargetName,
			&rec.SessionID,
			&rec.GrantID,
			&rec.ClientIP,
			&detailsRaw,
		); err != nil {
			return nil, err
		}
		var details struct {
			CertSerial    int64  `json:"cert_serial"`
			CertKeyID     string `json:"cert_key_id"`
			Principal     string `json:"principal"`
			ValidBefore   string `json:"valid_before"`
			CAFingerprint string `json:"ca_fingerprint"`
		}
		if json.Unmarshal([]byte(detailsRaw), &details) == nil {
			rec.Serial = details.CertSerial
			rec.KeyID = details.CertKeyID
			rec.Principal = details.Principal
			rec.ValidBefore = details.ValidBefore
			rec.CAFingerprint = details.CAFingerprint
			rec.Revoked = revokedSet[rec.Serial]
			if vb, parseErr := store.ParseTime(details.ValidBefore); parseErr == nil {
				rec.Active = vb.After(now) && !rec.Revoked
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// RevokeSSHCertSerial records an ephemeral SSH User CA certificate serial as revoked for OpenSSH KRL export.
func (b *Broker) RevokeSSHCertSerial(ctx context.Context, actor ActorContext, serial int64, keyID, reason string) (RevokedSSHCertRecord, error) {
	if serial <= 0 {
		return RevokedSSHCertRecord{}, errors.New("certificate serial must be a positive integer")
	}
	keyID = strings.TrimSpace(keyID)
	if utf8.RuneCountInString(keyID) > 256 || hasControlChar(keyID) {
		return RevokedSSHCertRecord{}, errors.New("certificate key_id must be at most 256 characters without control characters")
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		return RevokedSSHCertRecord{}, errors.New("revocation reason cannot exceed 500 characters")
	}
	if reason == "" {
		reason = "Revoked by administrator"
	}
	now := store.FormatTime(store.NowUTC())
	if _, err := b.db.ExecContext(ctx, `
		INSERT INTO ssh_ca_revocations (serial, key_id, reason, revoked_by, revoked_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(serial) DO UPDATE SET
			key_id = CASE WHEN excluded.key_id != '' THEN excluded.key_id ELSE ssh_ca_revocations.key_id END,
			reason = excluded.reason,
			revoked_by = excluded.revoked_by,
			revoked_at = excluded.revoked_at`,
		serial, keyID, reason, actor.Email, now,
	); err != nil {
		return RevokedSSHCertRecord{}, fmt.Errorf("record ssh certificate revocation: %w", err)
	}
	rec := RevokedSSHCertRecord{
		Serial:    serial,
		KeyID:     keyID,
		Reason:    reason,
		RevokedBy: actor.Email,
		RevokedAt: now,
	}
	if b.audit != nil {
		_, _ = b.audit.Record(ctx, audit.Entry{
			Action:     "ssh_ca.cert_revoked",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			ClientIP:   actor.ClientIP,
			Reason:     reason,
			Details: map[string]any{
				"cert_serial": serial,
				"cert_key_id": keyID,
			},
		})
	}
	return rec, nil
}

// RevokeSSHCertsForSession finds any ephemeral SSH User CA certificates issued for sessionID
// and records their serials in the OpenSSH KRL revocation table.
func (b *Broker) RevokeSSHCertsForSession(ctx context.Context, actor ActorContext, sessionID, reason string) (int, error) {
	return b.revokeSSHCertsByColumn(ctx, actor, "session_id", strings.TrimSpace(sessionID), reason)
}

// RevokeSSHCertsForGrant finds all ephemeral SSH User CA certificates issued under grantID
// and records their serials in the OpenSSH KRL revocation table.
func (b *Broker) RevokeSSHCertsForGrant(ctx context.Context, actor ActorContext, grantID, reason string) (int, error) {
	return b.revokeSSHCertsByColumn(ctx, actor, "grant_id", strings.TrimSpace(grantID), reason)
}

func (b *Broker) revokeSSHCertsByColumn(ctx context.Context, actor ActorContext, col, val, reason string) (int, error) {
	if val == "" || (col != "session_id" && col != "grant_id") {
		return 0, nil
	}
	query := fmt.Sprintf(`SELECT details_json FROM audit_events WHERE action = 'ssh_ca.cert_issued' AND %s = ?`, col)
	rows, err := b.db.QueryContext(ctx, query, val)
	if err != nil {
		return 0, fmt.Errorf("lookup issued ssh certs by %s: %w", col, err)
	}
	type certRef struct {
		serial int64
		keyID  string
	}
	var refs []certRef
	for rows.Next() {
		var detailsRaw string
		if sErr := rows.Scan(&detailsRaw); sErr != nil {
			rows.Close()
			return 0, fmt.Errorf("scan issued ssh cert by %s: %w", col, sErr)
		}
		var d struct {
			CertSerial int64  `json:"cert_serial"`
			CertKeyID  string `json:"cert_key_id"`
		}
		if json.Unmarshal([]byte(detailsRaw), &d) == nil && d.CertSerial > 0 {
			refs = append(refs, certRef{serial: d.CertSerial, keyID: d.CertKeyID})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	revoked := 0
	for _, ref := range refs {
		if _, rErr := b.RevokeSSHCertSerial(ctx, actor, ref.serial, ref.keyID, reason); rErr == nil {
			revoked++
		}
	}
	return revoked, nil
}

// ListRevokedSSHCerts returns all revoked ephemeral SSH User CA certificate serials in ascending serial order.
func (b *Broker) ListRevokedSSHCerts(ctx context.Context) ([]RevokedSSHCertRecord, error) {
	rows, err := b.db.QueryContext(ctx, `
		SELECT serial, key_id, reason, revoked_by, revoked_at
		FROM ssh_ca_revocations
		ORDER BY serial ASC`)
	if err != nil {
		return nil, fmt.Errorf("list ssh certificate revocations: %w", err)
	}
	defer rows.Close()

	out := make([]RevokedSSHCertRecord, 0)
	for rows.Next() {
		var rec RevokedSSHCertRecord
		if err := rows.Scan(&rec.Serial, &rec.KeyID, &rec.Reason, &rec.RevokedBy, &rec.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// BuildOpenSSHKRLSpec renders a standard OpenSSH key revocation specification file suitable for
// compilation via `ssh-keygen -k -f /etc/ssh/sliprail.krl -s /etc/ssh/sliprail_ca.pub <spec>`.
func (b *Broker) BuildOpenSSHKRLSpec(ctx context.Context) (string, int, error) {
	recs, err := b.ListRevokedSSHCerts(ctx)
	if err != nil {
		return "", 0, err
	}
	var sb strings.Builder
	sb.WriteString("# Sliprail Ephemeral OpenSSH User CA Key Revocation List (KRL) Specification\n")
	sb.WriteString("# Compile on target hosts: ssh-keygen -k -f /etc/ssh/sliprail.krl -s /etc/ssh/sliprail_ca.pub sliprail-krl.spec\n")
	sb.WriteString("# Enable in /etc/ssh/sshd_config: RevokedKeys /etc/ssh/sliprail.krl\n")
	sb.WriteString("# Do that only once the file exists. Without it, sshd refuses every sign-in with a key.\n")
	sb.WriteString(fmt.Sprintf("# Generated UTC: %s | Revoked serials: %d\n", store.FormatTime(store.NowUTC()), len(recs)))
	for _, r := range recs {
		sb.WriteString(fmt.Sprintf("serial: %d\n", r.Serial))
	}
	return sb.String(), len(recs), nil
}

// GetSSHCAInfo returns the public metadata for Sliprail's SSH User CA (never private key material).
func (b *Broker) GetSSHCAInfo(ctx context.Context) (SSHCAPublicInfo, error) {
	var pubKey, fp, createdAt, rotatedAt string
	var serial int64
	err := b.db.QueryRowContext(ctx, `
		SELECT public_key, fingerprint, serial_counter, created_at, rotated_at
		FROM ssh_ca_keys WHERE id = ?`, sshUserCAID,
	).Scan(&pubKey, &fp, &serial, &createdAt, &rotatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SSHCAPublicInfo{Initialised: false}, nil
	}
	if err != nil {
		return SSHCAPublicInfo{}, fmt.Errorf("load ssh ca info: %w", err)
	}
	algorithm, _, _ := strings.Cut(pubKey, " ")
	return SSHCAPublicInfo{
		Initialised:       true,
		PublicKey:         pubKey,
		Fingerprint:       fp,
		Algorithm:         algorithm,
		CertsIssued:       serial,
		CreatedAt:         createdAt,
		RotatedAt:         rotatedAt,
		SSHDConfigSnippet: "TrustedUserCAKeys /etc/ssh/sliprail_ca.pub",
	}, nil
}

// InitOrRotateSSHCA generates an SSH User CA private key of a kind (KeyEd25519 or KeyECDSA) strictly inside server memory. Without a kind,
// a new key is of the kind that the last one had, and the first is Ed25519. It
// encrypts it with AES-256-GCM bound to the vault master key, zeroes raw bytes, and returns only the public CA key.
func (b *Broker) InitOrRotateSSHCA(ctx context.Context, actor ActorContext, rotate bool, kind string) (SSHCAPublicInfo, error) {
	if b.cipher == nil {
		return SSHCAPublicInfo{}, errors.New("local vault cipher is not configured")
	}

	existing, err := b.GetSSHCAInfo(ctx)
	if err != nil {
		return SSHCAPublicInfo{}, err
	}
	if existing.Initialised && !rotate {
		return existing, nil
	}

	if kind == "" {
		kind = keyKind(existing.Algorithm)
	}
	priv, err := newSSHKey(kind)
	if err != nil {
		return SSHCAPublicInfo{}, fmt.Errorf("generate ssh ca keypair: %w", err)
	}
	defer vault.WipeParsedPrivateKey(priv)

	pemBlock, err := ssh.MarshalPrivateKey(priv, "sliprail-user-ca")
	if err != nil {
		return SSHCAPublicInfo{}, fmt.Errorf("marshal ssh ca private key: %w", err)
	}
	defer vault.ZeroBytes(pemBlock.Bytes)
	pemBytes := pem.EncodeToMemory(pemBlock)
	defer vault.ZeroBytes(pemBytes)

	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return SSHCAPublicInfo{}, fmt.Errorf("derive ssh ca public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " sliprail-user-ca"
	fp := ssh.FingerprintSHA256(sshPub)

	ct, nonce, err := b.cipher.Seal([]byte(sshUserCAAAD), pemBytes)
	if err != nil {
		return SSHCAPublicInfo{}, fmt.Errorf("encrypt ssh ca key: %w", err)
	}

	now := store.FormatTime(store.NowUTC())
	action := "ssh_ca.initialised"
	rotated := existing.Initialised
	if !existing.Initialised {
		res, insertErr := b.db.ExecContext(ctx, `
			INSERT OR IGNORE INTO ssh_ca_keys (id, public_key, fingerprint, ciphertext, nonce, serial_counter, created_at, rotated_at)
			VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
			sshUserCAID, pubLine, fp, ct, nonce, now, now,
		)
		if insertErr != nil {
			return SSHCAPublicInfo{}, fmt.Errorf("store ssh ca key: %w", insertErr)
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			// Another concurrent caller initialised the CA first.
			if !rotate {
				return b.GetSSHCAInfo(ctx)
			}
			rotated = true
		}
	}
	if rotated {
		action = "ssh_ca.rotated"
		if _, err = b.db.ExecContext(ctx, `
			UPDATE ssh_ca_keys
			SET public_key = ?, fingerprint = ?, ciphertext = ?, nonce = ?, rotated_at = ?
			WHERE id = ?`,
			pubLine, fp, ct, nonce, now, sshUserCAID,
		); err != nil {
			return SSHCAPublicInfo{}, fmt.Errorf("store ssh ca key: %w", err)
		}
	}

	if b.audit != nil {
		_, _ = b.audit.Record(ctx, audit.Entry{
			Action:     action,
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"ca_fingerprint": fp,
				"algorithm":      sshPub.Type(),
				"rotated":        rotated,
			},
		})
	}

	return b.GetSSHCAInfo(ctx)
}

const maxEphemeralCertTTL = 24 * time.Hour

func isValidSSHPrincipal(p string) bool {
	if len(p) == 0 || len(p) > 64 || p[0] == '-' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func sanitiseCertKeyIDPart(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IssueEphemeralUserCert mints a single-session, short-lived OpenSSH user certificate bound strictly
// to the caller's JIT grant expiry, remote principal, and restricted least-privilege SSH extensions.
func (b *Broker) IssueEphemeralUserCert(
	ctx context.Context,
	actor ActorContext,
	principal string,
	targetID, targetName, sessionID, grantID string,
	validBefore time.Time,
) (*IssuedSSHCert, error) {
	if b.cipher == nil {
		return nil, errors.New("local vault cipher is not configured")
	}
	principal = strings.TrimSpace(principal)
	if !isValidSSHPrincipal(principal) {
		return nil, fmt.Errorf("invalid ssh certificate principal %q (must be 1-64 safe username characters)", principal)
	}
	now := time.Now().UTC()
	if validBefore.IsZero() || !validBefore.After(now) {
		return nil, errors.New("the access has ended, so there is no certificate for it")
	}
	if validBefore.Sub(now) > maxEphemeralCertTTL {
		return nil, fmt.Errorf("ephemeral SSH certificate lifetime exceeds hard 24h security ceiling")
	}

	// Atomically increment the CA serial counter in a single write statement so concurrent
	// sessions always receive strictly unique, monotonic certificate serials without races.
	var (
		caFP      string
		ct, nonce []byte
		serial    int64
	)
	err := b.db.QueryRowContext(ctx, `
		UPDATE ssh_ca_keys
		SET serial_counter = serial_counter + 1
		WHERE id = ?
		RETURNING fingerprint, ciphertext, nonce, serial_counter`, sshUserCAID,
	).Scan(&caFP, &ct, &nonce, &serial)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSSHCANotInitialised
	}
	if err != nil {
		return nil, fmt.Errorf("allocate ssh ca certificate serial: %w", err)
	}

	caPEM, err := b.cipher.Open([]byte(sshUserCAAAD), ct, nonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt ssh ca private key: %w", err)
	}
	defer vault.ZeroBytes(caPEM)

	rawCAKey, err := ssh.ParseRawPrivateKey(caPEM)
	if err != nil {
		return nil, fmt.Errorf("parse ssh ca private key: %w", err)
	}
	defer vault.WipeParsedPrivateKey(rawCAKey)
	caSigner, err := ssh.NewSignerFromKey(rawCAKey)
	if err != nil {
		return nil, fmt.Errorf("parse ssh ca signer: %w", err)
	}

	// Generate a fresh ephemeral keypair strictly in RAM for this single SSH session. A host that needs ECDSA needs it here too.
	ephPrivRaw, err := newSSHKey(keyKind(caSigner.PublicKey().Type()))
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral session key: %w", err)
	}
	ephSigner, err := ssh.NewSignerFromKey(ephPrivRaw)
	if err != nil {
		vault.WipeParsedPrivateKey(ephPrivRaw)
		return nil, fmt.Errorf("build ephemeral ssh signer: %w", err)
	}
	ephPub, err := ssh.NewPublicKey(ephPrivRaw.Public())
	if err != nil {
		vault.WipeParsedPrivateKey(ephPrivRaw)
		return nil, fmt.Errorf("derive ephemeral public key: %w", err)
	}

	keyID := fmt.Sprintf("sliprail:%s:grant=%s:session=%s",
		sanitiseCertKeyIDPart(actor.Email), sanitiseCertKeyIDPart(grantID), sanitiseCertKeyIDPart(sessionID))
	cert := &ssh.Certificate{
		Key:             ephPub,
		Serial:          uint64(serial),
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(validBefore.UTC().Unix()),
		Permissions: ssh.Permissions{
			// Strictest least-privilege SSH extensions: allow PTY only.
			// Explicitly omits port forwarding, agent forwarding, X11 forwarding, and ~/.ssh/rc execution.
			Extensions: map[string]string{
				"permit-pty": "",
			},
		},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		vault.WipeParsedPrivateKey(ephPrivRaw)
		return nil, fmt.Errorf("sign ephemeral user certificate: %w", err)
	}

	certSigner, err := ssh.NewCertSigner(cert, ephSigner)
	if err != nil {
		vault.WipeParsedPrivateKey(ephPrivRaw)
		return nil, fmt.Errorf("construct ssh cert signer: %w", err)
	}

	validBeforeStr := store.FormatTime(validBefore)
	if b.audit != nil {
		if _, err := b.audit.Record(ctx, audit.Entry{
			Action:     "ssh_ca.cert_issued",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			TargetID:   targetID,
			TargetName: targetName,
			SessionID:  sessionID,
			GrantID:    grantID,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"cert_serial":    serial,
				"cert_key_id":    keyID,
				"principal":      principal,
				"valid_before":   validBeforeStr,
				"ca_fingerprint": caFP,
			},
		}); err != nil {
			vault.WipeParsedPrivateKey(ephPrivRaw)
			return nil, fmt.Errorf("the certificate could not be logged, so it was not issued: %w", err)
		}
	}

	return &IssuedSSHCert{
		Signer:        certSigner,
		Serial:        uint64(serial),
		KeyID:         keyID,
		Principal:     principal,
		ValidBefore:   validBeforeStr,
		CAFingerprint: caFP,
		privateKey:    ephPrivRaw,
	}, nil
}
