package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func generateEncryptedTestSSHKeyPEM(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test-encrypted", []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal encrypted ssh key: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestKeyringMediaTypeParsingAndEdgeCases(t *testing.T) {
	sshPEM := generateTestSSHKeyPEM(t)

	// Content-Type with whitespace around semicolon and extra charset parameter must parse cleanly.
	rec := CredentialRecord{Kind: KindSSHPrivateKey, Username: "fallback-user"}
	payload, err := ParseKeyringSecret(
		rec,
		"Application/Vnd.Keyring.SSH-Key+JSON; charset=utf-8; v=1",
		mustJSON(t, map[string]string{
			"username":    "  au-ops  ",
			"private_key": sshPEM,
			"passphrase":  "vault-passphrase",
		}),
	)
	if err != nil {
		t.Fatalf("expected RFC media-type parsing to succeed, got %v", err)
	}
	if payload.Username != "au-ops" || string(payload.PrivateKey) != sshPEM || string(payload.Passphrase) != "vault-passphrase" {
		t.Fatalf("unexpected parsed Keyring ssh-key payload: user=%q", payload.Username)
	}
	payload.Wipe()

	// Unsupported Keyring schema version must fail closed.
	if _, err := ParseKeyringSecret(rec, "application/vnd.keyring.ssh-key+json; v=2", `{"private_key":"x"}`); err == nil || !strings.Contains(err.Error(), "schema version") {
		t.Fatalf("expected unsupported schema version rejection, got %v", err)
	}

	// Missing required fields inside typed Keyring payloads must fail cleanly.
	if _, err := ParseKeyringSecret(rec, KeyringContentTypeSSHKey, `{"username":"ops"}`); err == nil {
		t.Fatalf("expected missing private_key error")
	}
	if _, err := ParseKeyringSecret(rec, KeyringContentTypeLogin, `{"username":"ops"}`); err == nil {
		t.Fatalf("expected missing password error")
	}
	if _, err := ParseKeyringSecret(rec, KeyringContentTypeAPIKey, `{"endpoint":"https://api.example"}`); err == nil {
		t.Fatalf("expected missing api-key error")
	}
	if _, err := ParseKeyringSecret(rec, KeyringContentTypeLogin, `{not-json`); err == nil {
		t.Fatalf("expected malformed JSON error")
	}

	// Untyped JSON payload fallback works for Keyring API key and username fallback.
	fallbackPayload, err := ParseKeyringSecret(
		CredentialRecord{Kind: KindCloudToken, Username: "cloud-svc"},
		"application/json",
		`{"key":"tok-au-123"}`,
	)
	if err != nil || fallbackPayload.Username != "cloud-svc" || string(fallbackPayload.Token) != "tok-au-123" {
		t.Fatalf("unexpected untyped JSON fallback payload: %+v err=%v", fallbackPayload, err)
	}
	fallbackPayload.Wipe()
}

func TestBuildKeyVaultSecretURLHardening(t *testing.T) {
	defaultVault := "https://kv-sydney.vault.azure.net"

	// Valid relative and full URLs must be accepted.
	for _, good := range []string{
		"prod-ssh-key",
		"prod-ssh-key/a1b2c3d4",
		"https://kv-sydney.vault.azure.net/secrets/prod-ssh-key",
		"https://kv-sydney.vault.azure.net/secrets/prod-ssh-key/a1b2c3d4",
	} {
		u, err := buildKeyVaultSecretURL(defaultVault, good)
		if err != nil {
			t.Fatalf("expected valid Key Vault ref %q accepted, got err=%v", good, err)
		}
		if !strings.Contains(u, "/secrets/") || !strings.Contains(u, "api-version=7.4") {
			t.Fatalf("unexpected constructed Key Vault URL for %q: %s", good, u)
		}
	}

	// Path traversal, scheme smuggling, userinfo, fragments, query injection, non-443 ports, multi-label hosts, and non-/secrets/ paths must be rejected.
	for _, bad := range []string{
		"../keys/master-key",
		"prod/../../keys/master",
		"prod?api-version=1.0",
		"prod#fragment",
		"prod/v1/extra",
		"HTTP://169.254.169.254/metadata/identity",
		"file:///etc/passwd",
		"https://user:secret@kv-sydney.vault.azure.net/secrets/prod",
		"https://kv-sydney.vault.azure.net/secrets/prod#frag",
		"https://kv-sydney.vault.azure.net/keys/admin-key",
		"https://kv-sydney.vault.azure.net/secrets/%2e%2e/keys/admin",
		"https://kv-sydney.vault.azure.net/secrets/",
		"https://kv-sydney.vault.azure.net/secrets/prod/v1/extra",
		"https://kv-sydney.vault.azure.net/secrets/prod%2f..%2fkeys",
		"https://kv-sydney.vault.azure.net/secrets/prod?api-version=7.4&injected=1",
		"https://kv-sydney.vault.azure.net:8443/secrets/prod",
		"https://evil.sub.vault.azure.net/secrets/prod",
		"https://kv-sydney.vault.azure.net/secrets/prod\x00spoof",
		"https://kv-sydney.vault.azure.net/secrets/prod\x1b[31m",
	} {
		if u, err := buildKeyVaultSecretURL(defaultVault, bad); err == nil {
			t.Fatalf("expected buildKeyVaultSecretURL to reject %q, but got %q", bad, u)
		}
	}

	// Empty JSON object without secret fields must fail closed in mapPlainOrJSONSecret.
	if _, err := mapPlainOrJSONSecret(CredentialRecord{Kind: KindSSHPassword}, `{"unrelated":"value"}`); err == nil {
		t.Fatalf("expected mapPlainOrJSONSecret to reject JSON object lacking secret fields")
	}
}

func TestBrokerTestResolvePassphraseAndAtomicDeleteWithForce(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "probe.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	br := NewBroker(st, cipher, auditLog)
	actor := ActorContext{UserID: "u-admin", Email: "carol@acme.demo", Role: "admin", ClientIP: "127.0.0.1"}

	// 1. Encrypted SSH key with passphrase must create and pass TestResolve without leaking secret bytes.
	passphrase := "SovereignPassphrase!2026"
	encPEM := generateEncryptedTestSSHKeyPEM(t, passphrase)
	meta, err := br.Create(ctx, actor, CreateInput{
		Name:       "syd-encrypted-ssh",
		Provider:   ProviderLocal,
		Kind:       KindSSHPrivateKey,
		Username:   "opsadmin",
		PrivateKey: encPEM,
		Passphrase: passphrase,
	})
	if err != nil {
		t.Fatalf("create passphrase-protected SSH credential: %v", err)
	}
	probeRes, err := br.TestResolve(ctx, actor, meta.ID)
	if err != nil {
		t.Fatalf("TestResolve: %v", err)
	}
	if !probeRes.OK || !strings.HasPrefix(probeRes.Fingerprint, "SHA256:") {
		t.Fatalf("expected OK probe with SSH fingerprint, got %+v", probeRes)
	}
	rawProbe, _ := json.Marshal(probeRes)
	if strings.Contains(string(rawProbe), passphrase) || strings.Contains(string(rawProbe), "PRIVATE KEY") {
		t.Fatalf("TestResolve output leaked secret material: %s", string(rawProbe))
	}

	// 2. Unconfigured external provider must fail cleanly inside TestResolve (OK=false, nil err).
	extMeta, err := br.Create(ctx, actor, CreateInput{
		Name:        "kv-unconfigured-test",
		Provider:    ProviderAzureKeyVault,
		Kind:        KindSSHPassword,
		ExternalRef: "https://kv-sydney.vault.azure.net/secrets/test",
	})
	if err != nil {
		t.Fatalf("create external ref: %v", err)
	}
	extProbe, err := br.TestResolve(ctx, actor, extMeta.ID)
	if err != nil || extProbe.OK || !strings.Contains(extProbe.Error, "not set up to read secrets from Azure Key Vault") {
		t.Fatalf("expected unconfigured provider failure in TestResolve, got %+v err=%v", extProbe, err)
	}

	// 3. Name and ExternalRef length / control-character validation.
	if _, err := br.Create(ctx, actor, CreateInput{
		Name:     strings.Repeat("a", 129),
		Provider: ProviderLocal,
		Kind:     KindSSHPassword,
		Password: "secret",
	}); err == nil {
		t.Fatalf("expected overly long credential name rejected")
	}
	if _, err := br.Create(ctx, actor, CreateInput{
		Name:        "kv-ctrl-ref",
		Provider:    ProviderAzureKeyVault,
		Kind:        KindSSHPassword,
		ExternalRef: "https://kv-sydney.vault.azure.net/secrets/test\x00",
	}); err == nil {
		t.Fatalf("expected control char in external_ref rejected on Create")
	}
	if _, err := br.Rotate(ctx, actor, extMeta.ID, RotateInput{
		ExternalRef: "https://kv-sydney.vault.azure.net/secrets/bad\nref",
	}); err == nil {
		t.Fatalf("expected control char in external_ref rejected on Rotate")
	}

	// 4. Bind credential to a target, verify Delete fails closed with ErrCredentialInUse, and DeleteWithForce unbinds + deletes atomically.
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO targets (id, name, protocol, hostname, port, environment, eam_tier, network_path, credential_id, created_at, updated_at)
		VALUES ('t-bound', 'syd-bound-01', 'ssh', '127.0.0.1', 22, 'production', 1, 'direct', ?, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')`,
		meta.ID,
	); err != nil {
		t.Fatalf("insert bound target: %v", err)
	}
	if err := br.Delete(ctx, actor, meta.ID); !errors.Is(err, ErrCredentialInUse) {
		t.Fatalf("expected ErrCredentialInUse when deleting bound credential, got %v", err)
	}
	if err := br.DeleteWithForce(ctx, actor, meta.ID, true); err != nil {
		t.Fatalf("expected DeleteWithForce(true) to unbind and delete, got %v", err)
	}
	var credID string
	if err := st.DB().QueryRowContext(ctx, `SELECT COALESCE(credential_id, '') FROM targets WHERE id = 't-bound'`).Scan(&credID); err != nil || credID != "" {
		t.Fatalf("expected target credential_id unbound after DeleteWithForce, got %q (err=%v)", credID, err)
	}
	// Repeating delete must report ErrNotFound cleanly.
	if err := br.DeleteWithForce(ctx, actor, meta.ID, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on already-deleted credential, got %v", err)
	}

	// 5. Rotating an AD RDP local credential preserves Domain when omitted, rejects control chars, and concurrent provider registration is race-free.
	rdpCred, err := br.Create(ctx, actor, CreateInput{
		Name:     "syd-ad-rdp-cred",
		Provider: ProviderLocal,
		Kind:     KindRDPPassword,
		Username: "svc-rdp",
		Domain:   "ACME-CORP",
		Password: "InitialPassword!1",
	})
	if err != nil {
		t.Fatalf("create rdp credential: %v", err)
	}
	if _, err := br.Create(ctx, actor, CreateInput{
		Name:     "bad\nname",
		Provider: ProviderLocal,
		Kind:     KindSSHPassword,
		Password: "x",
	}); err == nil {
		t.Fatalf("expected control char in credential name rejected")
	}
	if _, err := br.Rotate(ctx, actor, rdpCred.ID, RotateInput{
		Password: "RotatedPassword!2",
	}); err != nil {
		t.Fatalf("rotate rdp password: %v", err)
	}
	resolvedRDP, _, err := br.Resolve(ctx, actor, rdpCred.ID, Destination{TargetID: "t-rdp", TargetName: "win-01"}, "s-rdp", "g-rdp")
	if err != nil {
		t.Fatalf("resolve rotated rdp: %v", err)
	}
	defer resolvedRDP.Wipe()
	if resolvedRDP.Domain != "ACME-CORP" || string(resolvedRDP.Password) != "RotatedPassword!2" {
		t.Fatalf("expected AD domain preserved across password rotation, got domain=%q", resolvedRDP.Domain)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			br.RegisterProvider(&AzureKeyVaultProvider{})
		}()
		go func() {
			defer wg.Done()
			_, _ = br.TestResolve(ctx, actor, rdpCred.ID)
		}()
	}
	wg.Wait()

	// 6. Keyring login secrets preserve Active Directory domain from JSON payload and fallback username from record.
	krPayload, err := ParseKeyringSecret(
		CredentialRecord{Kind: KindRDPPassword, Username: "fallback-user"},
		KeyringContentTypeLogin,
		`{"username":"ad-admin","domain":"ACME-SYD","password":"KrSecret!2026"}`,
	)
	if err != nil {
		t.Fatalf("ParseKeyringSecret login with domain: %v", err)
	}
	defer krPayload.Wipe()
	if krPayload.Username != "ad-admin" || krPayload.Domain != "ACME-SYD" || string(krPayload.Password) != "KrSecret!2026" {
		t.Fatalf("unexpected Keyring login payload with domain: %+v", krPayload)
	}
	krFallback, err := ParseKeyringSecret(
		CredentialRecord{Kind: KindRDPPassword, Username: "fallback-user"},
		KeyringContentTypeLogin,
		`{"password":"KrSecret!2026"}`,
	)
	if err != nil {
		t.Fatalf("ParseKeyringSecret login fallback: %v", err)
	}
	defer krFallback.Wipe()
	if krFallback.Username != "fallback-user" || krFallback.Domain != "" {
		t.Fatalf("expected fallback username from record and empty domain, got %+v", krFallback)
	}
	if _, err := ParseKeyringSecret(
		CredentialRecord{Kind: KindRDPPassword},
		KeyringContentTypeLogin,
		`{"username":"ad-admin","domain":"ACME\r\nINJECT","password":"KrSecret!2026"}`,
	); err == nil {
		t.Fatalf("expected Keyring login domain with control characters to be rejected")
	}
	if _, err := ParseKeyringSecret(
		CredentialRecord{Kind: KindSSHPrivateKey},
		KeyringContentTypeSSHKey,
		`{"username":"ops\x00user","private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\n..."}`,
	); err == nil {
		t.Fatalf("expected Keyring ssh-key username with control characters to be rejected")
	}

	// 7. Entra token endpoint transport error must redact secret query params & paths from *url.Error.
	tokSrc := &EntraClientCredentialsTokenSource{
		TenantID:      "tenant-1",
		ClientID:      "client-1",
		ClientSecret:  "secret-1",
		TokenEndpoint: "https://127.0.0.1:1/tenant-1/oauth2/token?secret=ENTRA_SECRET_QUERY",
		HTTPClient:    &http.Client{Timeout: 500 * time.Millisecond},
	}
	if _, err := tokSrc.AccessToken(ctx); err == nil {
		t.Fatalf("expected unreachable Entra token endpoint error")
	} else if strings.Contains(err.Error(), "ENTRA_SECRET_QUERY") || !strings.Contains(err.Error(), "https://127.0.0.1:1/<redacted>") {
		t.Fatalf("Entra token transport error leaked query or missed redaction: %v", err)
	}
}
