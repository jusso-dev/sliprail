package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"strings"
)

// Keyring typed secret content types (matching Keyring's Key Vault conventions).
const (
	KeyringContentTypeSSHKey = "application/vnd.keyring.ssh-key+json;v=1"
	KeyringContentTypeLogin  = "application/vnd.keyring.login+json;v=1"
	KeyringContentTypeAPIKey = "application/vnd.keyring.api-key+json;v=1"
)

type keyringSSHKeyPayload struct {
	Username   string `json:"username"`
	Host       string `json:"host"`
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
}

type keyringLoginPayload struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Domain   string `json:"domain"`
	Password string `json:"password"`
	Notes    string `json:"notes"`
}

type keyringAPIKeyPayload struct {
	Key      string `json:"key"`
	Endpoint string `json:"endpoint"`
	Notes    string `json:"notes"`
}

// KeyringProvider resolves secrets managed through the Keyring console
// (stored in Azure Key Vault using Keyring's typed JSON content types).
type KeyringProvider struct {
	KeyVault *AzureKeyVaultProvider
}

func (p *KeyringProvider) Type() ProviderType {
	return ProviderKeyring
}

func (p *KeyringProvider) Resolve(ctx context.Context, rec CredentialRecord) (*SecretPayload, error) {
	if p.KeyVault == nil {
		return nil, errors.New("Keyring adapter requires an Azure Key Vault client configuration")
	}
	kvResp, err := p.KeyVault.fetchSecret(ctx, rec.ExternalRef)
	if err != nil {
		return nil, fmt.Errorf("keyring vault fetch: %w", err)
	}
	return ParseKeyringSecret(rec, kvResp.ContentType, kvResp.Value)
}

// ParseKeyringSecret decodes a Keyring-typed Key Vault secret (or plain fallback) into a SecretPayload.
func ParseKeyringSecret(rec CredentialRecord, contentType, rawValue string) (*SecretPayload, error) {
	mediaType := ""
	var params map[string]string
	if ct := strings.TrimSpace(contentType); ct != "" {
		if mt, p, err := mime.ParseMediaType(ct); err == nil {
			mediaType = strings.ToLower(strings.TrimSpace(mt))
			params = p
		} else {
			mediaType = strings.ToLower(ct)
		}
	}
	if v := strings.TrimSpace(params["v"]); v != "" && v != "1" && strings.HasPrefix(mediaType, "application/vnd.keyring.") {
		return nil, fmt.Errorf("unsupported Keyring secret schema version %q", v)
	}

	switch mediaType {
	case "application/vnd.keyring.ssh-key+json":
		var k keyringSSHKeyPayload
		if err := json.Unmarshal([]byte(rawValue), &k); err != nil {
			return nil, fmt.Errorf("decode Keyring ssh-key payload: %w", err)
		}
		if strings.TrimSpace(k.PrivateKey) == "" {
			return nil, errors.New("Keyring ssh-key secret is missing private_key")
		}
		user := strings.TrimSpace(k.Username)
		if user == "" {
			user = rec.Username
		}
		if hasControlChar(user) {
			return nil, errors.New("Keyring ssh-key username contains invalid control characters")
		}
		payload := &SecretPayload{
			Username:   user,
			PrivateKey: []byte(k.PrivateKey),
		}
		if k.Passphrase != "" {
			payload.Passphrase = []byte(k.Passphrase)
		}
		return payload, nil

	case "application/vnd.keyring.login+json":
		var k keyringLoginPayload
		if err := json.Unmarshal([]byte(rawValue), &k); err != nil {
			return nil, fmt.Errorf("decode Keyring login payload: %w", err)
		}
		if k.Password == "" {
			return nil, errors.New("Keyring login secret is missing password")
		}
		user := strings.TrimSpace(k.Username)
		if user == "" {
			user = rec.Username
		}
		domain := strings.TrimSpace(k.Domain)
		if hasControlChar(user) || hasControlChar(domain) {
			return nil, errors.New("Keyring login username or domain contains invalid control characters")
		}
		return &SecretPayload{
			Username: user,
			Domain:   domain,
			Password: []byte(k.Password),
		}, nil

	case "application/vnd.keyring.api-key+json":
		var k keyringAPIKeyPayload
		if err := json.Unmarshal([]byte(rawValue), &k); err != nil {
			return nil, fmt.Errorf("decode Keyring api-key payload: %w", err)
		}
		if k.Key == "" {
			return nil, errors.New("Keyring api-key secret is missing key")
		}
		return &SecretPayload{
			Username: rec.Username,
			Token:    []byte(k.Key),
		}, nil

	default:
		// Graceful fallback for untyped Key Vault secrets referenced through the Keyring adapter.
		return mapPlainOrJSONSecret(rec, rawValue)
	}
}
