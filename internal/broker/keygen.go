package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// GenerateSSHKeyInput configures server-side generation of a managed Ed25519 SSH keypair.
type GenerateSSHKeyInput struct {
	Name        string `json:"name"`
	Username    string `json:"username"`
	Description string `json:"description,omitempty"`
	Comment     string `json:"comment,omitempty"`

	AllowedHosts string `json:"allowed_hosts,omitempty"`
}

// GeneratedSSHKey returns the vault metadata and public key material for target authorised_keys provisioning.
// Private key material is sealed in AES-256-GCM server-side and never leaves the vault boundary.
type GeneratedSSHKey struct {
	Credential     CredentialMetadata `json:"credential"`
	PublicKey      string             `json:"public_key"`
	AuthorizedLine string             `json:"authorized_line"`
	Algorithm      string             `json:"algorithm"`
}

// GenerateSSHKey generates an Ed25519 SSH keypair strictly in server memory, encrypts the private key
// inside the local AES-256-GCM vault, zeroes plaintext buffers, and returns only the public key and metadata.
func (b *Broker) GenerateSSHKey(ctx context.Context, actor ActorContext, in GenerateSSHKeyInput) (GeneratedSSHKey, error) {
	if b.cipher == nil {
		return GeneratedSSHKey{}, errors.New("local vault cipher is not configured")
	}

	in.Name = strings.TrimSpace(in.Name)
	in.Username = strings.TrimSpace(in.Username)
	in.Description = strings.TrimSpace(in.Description)
	in.Comment = strings.TrimSpace(in.Comment)

	if in.Name == "" {
		return GeneratedSSHKey{}, errors.New("credential name is required")
	}
	if utf8.RuneCountInString(in.Name) > 128 || hasControlChar(in.Name) {
		return GeneratedSSHKey{}, errors.New("credential name must be at most 128 characters without control characters")
	}
	if in.Username == "" {
		return GeneratedSSHKey{}, errors.New("target SSH username is required")
	}
	if utf8.RuneCountInString(in.Username) > 128 || hasControlChar(in.Username) {
		return GeneratedSSHKey{}, errors.New("target SSH username must be at most 128 characters without control characters")
	}
	if utf8.RuneCountInString(in.Description) > 500 {
		return GeneratedSSHKey{}, errors.New("credential description cannot exceed 500 characters")
	}
	allowedHosts, err := normaliseAllowedHosts(in.AllowedHosts)
	if err != nil {
		return GeneratedSSHKey{}, err
	}
	if in.Comment == "" {
		in.Comment = "sliprail:" + in.Name
	}
	// Strip CR/LF and control characters so Comment can never inject extra lines into authorized_keys.
	in.Comment = sanitiseAuthorizedKeyComment(in.Comment)
	if in.Comment == "" {
		in.Comment = "sliprail-managed-key"
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return GeneratedSSHKey{}, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	defer vault.ZeroBytes(priv)

	pemBlock, err := ssh.MarshalPrivateKey(priv, in.Comment)
	if err != nil {
		return GeneratedSSHKey{}, fmt.Errorf("marshal openssh private key: %w", err)
	}
	defer vault.ZeroBytes(pemBlock.Bytes)
	pemBytes := pem.EncodeToMemory(pemBlock)
	defer vault.ZeroBytes(pemBytes)

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return GeneratedSSHKey{}, fmt.Errorf("derive ssh public key: %w", err)
	}
	fingerprint := ssh.FingerprintSHA256(sshPub)
	pubKeyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	authorizedLine := pubKeyText + " " + in.Comment

	id := uuid.NewString()
	now := store.FormatTime(store.NowUTC())

	env := localSecretEnvelope{
		Username:   in.Username,
		PrivateKey: string(pemBytes),

		AllowedHosts: allowedHosts,
	}
	plain, err := json.Marshal(env)
	if err != nil {
		return GeneratedSSHKey{}, fmt.Errorf("marshal generated secret envelope: %w", err)
	}
	defer vault.ZeroBytes(plain)

	aad := credentialAAD(id, KindSSHPrivateKey)
	ciphertext, nonce, err := b.cipher.Seal(aad, plain)
	if err != nil {
		return GeneratedSSHKey{}, fmt.Errorf("encrypt generated ssh key: %w", err)
	}

	_, err = b.db.ExecContext(ctx, `
		INSERT INTO credentials (
			id, name, provider, kind, username, external_ref, fingerprint,
			ciphertext, nonce, description, created_by, created_at, rotated_at, allowed_hosts
		) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.Name, string(ProviderLocal), string(KindSSHPrivateKey), in.Username, fingerprint,
		ciphertext, nonce, in.Description, actor.Email, now, now, allowedHosts,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return GeneratedSSHKey{}, fmt.Errorf("credential name %q already exists", in.Name)
		}
		return GeneratedSSHKey{}, fmt.Errorf("store generated ssh credential: %w", err)
	}

	meta := CredentialMetadata{
		ID:          id,
		Name:        in.Name,
		Provider:    ProviderLocal,
		Kind:        KindSSHPrivateKey,
		Username:    in.Username,
		Fingerprint: fingerprint,
		Description: in.Description,
		CreatedBy:   actor.Email,
		CreatedAt:   now,
		RotatedAt:   now,

		AllowedHosts: allowedHosts,
	}

	if b.audit != nil {
		_, _ = b.audit.Record(ctx, audit.Entry{
			Action:     "credential.ssh_key_generated",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"credential_id":   meta.ID,
				"credential_name": meta.Name,
				"username":        meta.Username,
				"algorithm":       sshPub.Type(),
				"fingerprint":     meta.Fingerprint,
			},
		})
	}

	return GeneratedSSHKey{
		Credential:     meta,
		PublicKey:      pubKeyText,
		AuthorizedLine: authorizedLine,
		Algorithm:      sshPub.Type(),
	}, nil
}

func sanitiseAuthorizedKeyComment(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
			if b.Len() >= 128 {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}
