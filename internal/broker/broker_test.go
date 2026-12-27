package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func generateTestSSHKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatalf("marshal ssh key: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestLocalVaultBrokerCRUDRotateAndZeroExposure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "broker.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	br := NewBroker(st, c, auditLog)

	actor := ActorContext{UserID: "u-admin", Email: "carol@acme.demo", Role: "admin", ClientIP: "127.0.0.1"}
	pemKey := generateTestSSHKeyPEM(t)

	meta, err := br.Create(ctx, actor, CreateInput{
		Name:       "prod-bastion-ed25519",
		Provider:   ProviderLocal,
		Kind:       KindSSHPrivateKey,
		Username:   "opsadmin",
		PrivateKey: pemKey,
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	if !strings.HasPrefix(meta.Fingerprint, "SHA256:") {
		t.Fatalf("expected SSH fingerprint, got %q", meta.Fingerprint)
	}

	// Serialising metadata must never expose raw key bytes.
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("marshal meta: %v", err)
	}
	if strings.Contains(string(metaJSON), "PRIVATE KEY") {
		t.Fatalf("metadata JSON leaked private key material")
	}

	// Resolve server-side and verify secret material matches.
	payload, _, err := br.Resolve(ctx, actor, meta.ID, Destination{TargetID: "t-1", TargetName: "prod-bastion"}, "s-1", "g-1")
	if err != nil {
		t.Fatalf("resolve credential: %v", err)
	}
	if payload.Username != "opsadmin" || string(payload.PrivateKey) != pemKey {
		t.Fatalf("resolved payload mismatch")
	}
	payload.Wipe()
	if len(payload.PrivateKey) != 0 {
		t.Fatalf("expected payload wiped")
	}

	// Rotate to a new SSH key and verify fingerprint changes.
	newPEM := generateTestSSHKeyPEM(t)
	rotated, err := br.Rotate(ctx, actor, meta.ID, RotateInput{
		PrivateKey: newPEM,
	})
	if err != nil {
		t.Fatalf("rotate credential: %v", err)
	}
	if rotated.Fingerprint == meta.Fingerprint {
		t.Fatalf("expected rotated key fingerprint to change")
	}

	// Verify audit chain recorded create, broker, and rotate without errors.
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid || ver.TotalEvents != 3 {
		t.Fatalf("expected 3 valid audit events, got %+v (err=%v)", ver, err)
	}
}

func TestAzureKeyVaultAndKeyringAdapters(t *testing.T) {
	ctx := context.Background()
	sshPEM := generateTestSSHKeyPEM(t)

	var tokenCalls atomic.Int32
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/v2.0/token" {
			tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"mock-kv-token","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer mock-kv-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/secrets/keyring-prod-ssh":
			body, _ := json.Marshal(map[string]any{
				"id":          "https://kv-acme.vault.azure.net/secrets/keyring-prod-ssh/v1",
				"contentType": KeyringContentTypeSSHKey,
				"value": mustJSON(t, map[string]string{
					"username":    "syd-admin",
					"host":        "bastion.syd.internal",
					"private_key": sshPEM,
					"passphrase":  "",
				}),
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case "/secrets/keyring-rdp-login":
			body, _ := json.Marshal(map[string]any{
				"id":          "https://kv-acme.vault.azure.net/secrets/keyring-rdp-login/v1",
				"contentType": KeyringContentTypeLogin,
				"value": mustJSON(t, map[string]string{
					"url":      "rdp://win-dc01.corp.internal",
					"username": "CORP\\rdp-admin",
					"password": "VaultedPassword!2026",
					"notes":    "Tier 0 jump host",
				}),
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case "/secrets/plain-ssh-pass":
			body, _ := json.Marshal(map[string]any{
				"id":    "https://kv-acme.vault.azure.net/secrets/plain-ssh-pass/v1",
				"value": "PlainKVPass!99",
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockServer.Close()

	tokenSrc := &EntraClientCredentialsTokenSource{
		TenantID:      "au-tenant",
		ClientID:      "sliprail-sp",
		ClientSecret:  "test-secret",
		TokenEndpoint: mockServer.URL + "/oauth2/v2.0/token",
		HTTPClient:    mockServer.Client(),
	}
	kvProvider := &AzureKeyVaultProvider{
		DefaultVaultURL: mockServer.URL,
		TokenSource:     tokenSrc,
		HTTPClient:      mockServer.Client(),
	}
	keyringProvider := &KeyringProvider{
		KeyVault: kvProvider,
	}

	st, err := store.Open(filepath.Join(t.TempDir(), "adapters.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, _ := vault.NewCipher(key)
	br := NewBroker(st, c, audit.NewLogger(st, nil), kvProvider, keyringProvider)
	actor := ActorContext{UserID: "u-1", Email: "alice@acme.demo", Role: "operator"}

	// 1. Keyring SSH key secret.
	krSSH, err := br.Create(ctx, actor, CreateInput{
		Name:        "keyring-bastion-ssh",
		Provider:    ProviderKeyring,
		Kind:        KindSSHPrivateKey,
		ExternalRef: "keyring-prod-ssh",
	})
	if err != nil {
		t.Fatalf("create keyring ssh ref: %v", err)
	}
	sshPayload, _, err := br.Resolve(ctx, actor, krSSH.ID, Destination{TargetID: "t1", TargetName: "bastion"}, "s1", "g1")
	if err != nil {
		t.Fatalf("resolve keyring ssh: %v", err)
	}
	if sshPayload.Username != "syd-admin" || string(sshPayload.PrivateKey) != sshPEM {
		t.Fatalf("unexpected keyring ssh payload: user=%q", sshPayload.Username)
	}
	sshPayload.Wipe()

	// 2. Keyring Login (RDP) secret.
	krRDP, err := br.Create(ctx, actor, CreateInput{
		Name:        "keyring-win-dc01",
		Provider:    ProviderKeyring,
		Kind:        KindRDPPassword,
		ExternalRef: "keyring-rdp-login",
	})
	if err != nil {
		t.Fatalf("create keyring rdp ref: %v", err)
	}
	rdpPayload, _, err := br.Resolve(ctx, actor, krRDP.ID, Destination{TargetID: "t2", TargetName: "win-dc01"}, "s2", "g2")
	if err != nil {
		t.Fatalf("resolve keyring rdp: %v", err)
	}
	if rdpPayload.Username != `CORP\rdp-admin` || string(rdpPayload.Password) != "VaultedPassword!2026" {
		t.Fatalf("unexpected keyring rdp payload: user=%q", rdpPayload.Username)
	}
	rdpPayload.Wipe()

	// 3. Direct Azure Key Vault plain secret.
	kvCred, err := br.Create(ctx, actor, CreateInput{
		Name:        "kv-plain-pass",
		Provider:    ProviderAzureKeyVault,
		Kind:        KindSSHPassword,
		Username:    "linuxops",
		ExternalRef: mockServer.URL + "/secrets/plain-ssh-pass",
	})
	if err != nil {
		t.Fatalf("create kv ref: %v", err)
	}
	kvPayload, _, err := br.Resolve(ctx, actor, kvCred.ID, Destination{TargetID: "t3", TargetName: "app-01"}, "s3", "g3")
	if err != nil {
		t.Fatalf("resolve kv plain: %v", err)
	}
	if kvPayload.Username != "linuxops" || string(kvPayload.Password) != "PlainKVPass!99" {
		t.Fatalf("unexpected kv plain payload")
	}
	kvPayload.Wipe()

	// Token must have been cached across all 3 resolutions.
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("expected 1 cached OAuth2 token exchange, got %d", got)
	}
}

func TestAzureKeyVaultSSRFProtectionRedirectBlockAnd401TokenRefresh(t *testing.T) {
	ctx := context.Background()

	// 1. SSRF URL guard: IMDS, plain HTTP remote hosts, and non-Key-Vault HTTPS domains must be rejected.
	for _, bad := range []string{
		"http://169.254.169.254/metadata/identity/oauth2/token",
		"http://kv-acme.vault.azure.net/secrets/no-tls",
		"https://evil.example.com/secrets/steal-token",
		"https://vault.azure.net/secrets/bare-suffix",
	} {
		if _, err := buildKeyVaultSecretURL("", bad); err == nil {
			t.Fatalf("expected SSRF/URL guard to reject %q", bad)
		}
	}
	// Official Australian Azure Key Vault HTTPS URL must be accepted.
	if u, err := buildKeyVaultSecretURL("", "https://kv-acme-prod-au.vault.azure.net/secrets/prod-key"); err != nil || !strings.Contains(u, "api-version=7.4") {
		t.Fatalf("expected official Key Vault HTTPS URL accepted, got u=%q err=%v", u, err)
	}

	// 2. Redirects must never forward the Authorization bearer token, and 401 must invalidate + retry once!
	var tokenSeq atomic.Int32
	var redirectTargetHit atomic.Bool
	evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTarget.Close()

	mockKV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			n := tokenSeq.Add(1)
			tok := "stale-token"
			if n >= 2 {
				tok = "fresh-token"
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + tok + `","expires_in":3600}`))
		case "/secrets/redirect-trap":
			http.Redirect(w, r, evilTarget.URL+"/steal", http.StatusFound)
		case "/secrets/api-key-refresh":
			if r.Header.Get("Authorization") != "Bearer fresh-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := json.Marshal(map[string]any{
				"id":          "https://kv-acme.vault.azure.net/secrets/api-key-refresh/v1",
				"contentType": KeyringContentTypeAPIKey,
				"value":       mustJSON(t, map[string]string{"key": "keyring-cloud-token-99", "endpoint": "https://api.au.example"}),
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockKV.Close()

	tokenSrc := &EntraClientCredentialsTokenSource{
		TenantID:      "au-tenant",
		ClientID:      "sliprail-sp",
		ClientSecret:  "test-secret",
		TokenEndpoint: mockKV.URL + "/oauth2/v2.0/token",
		HTTPClient:    mockKV.Client(),
	}
	kvProvider := &AzureKeyVaultProvider{
		DefaultVaultURL: mockKV.URL,
		TokenSource:     tokenSrc,
		HTTPClient:      mockKV.Client(),
	}
	krProvider := &KeyringProvider{KeyVault: kvProvider}

	// Redirect trap must fail without touching evilTarget.
	if _, err := kvProvider.Resolve(ctx, CredentialRecord{Kind: KindSSHPassword, ExternalRef: "redirect-trap"}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}
	if redirectTargetHit.Load() {
		t.Fatalf("Key Vault HTTP client followed redirect and leaked bearer token!")
	}

	// Stale token gets 401 -> invalidates cache -> fetches fresh-token -> resolves Keyring API key!
	payload, err := krProvider.Resolve(ctx, CredentialRecord{Kind: KindCloudToken, ExternalRef: "api-key-refresh"})
	if err != nil {
		t.Fatalf("expected 401 token refresh retry to succeed, got %v", err)
	}
	if string(payload.Token) != "keyring-cloud-token-99" {
		t.Fatalf("unexpected keyring api-key payload: %q", string(payload.Token))
	}
	payload.Wipe()
	if tokenSeq.Load() != 2 {
		t.Fatalf("expected exactly 2 token exchanges (initial + refresh on 401), got %d", tokenSeq.Load())
	}
}

func TestEntraTokenConcurrentDeduplicationAndOversizeGuards(t *testing.T) {
	ctx := context.Background()
	var tokenHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/v2.0/token":
			tokenHits.Add(1)
			time.Sleep(25 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"deduped-tok","expires_in":3600}`))
		case "/oauth2/v2.0/oversize":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("A", maxEntraTokenRespBytes+64) + `","expires_in":3600}`))
		case "/secrets/oversize-secret":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"x","value":"` + strings.Repeat("B", maxKeyVaultRespBytes+64) + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Concurrent cold AccessToken callers must share strictly one Entra HTTP exchange.
	ts := &EntraClientCredentialsTokenSource{
		TenantID:      "au-tenant",
		ClientID:      "sliprail-sp",
		ClientSecret:  "test-secret",
		TokenEndpoint: srv.URL + "/oauth2/v2.0/token",
		HTTPClient:    srv.Client(),
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := ts.AccessToken(ctx)
			if err != nil {
				errCh <- err
				return
			}
			if tok != "deduped-tok" {
				errCh <- context.DeadlineExceeded
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AccessToken failed: %v", err)
	}
	if got := tokenHits.Load(); got != 1 {
		t.Fatalf("expected strictly 1 Entra token exchange across 10 concurrent callers, got %d", got)
	}

	// 2. Oversize Entra token response must fail closed with explicit size limit error.
	oversizeTS := &EntraClientCredentialsTokenSource{
		TenantID:      "au-tenant",
		ClientID:      "sliprail-sp",
		ClientSecret:  "test-secret",
		TokenEndpoint: srv.URL + "/oauth2/v2.0/oversize",
		HTTPClient:    srv.Client(),
	}
	if _, err := oversizeTS.AccessToken(ctx); err == nil || !strings.Contains(err.Error(), "security limit") {
		t.Fatalf("expected oversize Entra response rejection, got %v", err)
	}

	// 3. Oversize Key Vault secret response must fail closed with explicit size limit error.
	kv := &AzureKeyVaultProvider{
		DefaultVaultURL: srv.URL,
		TokenSource:     ts,
		HTTPClient:      srv.Client(),
	}
	if _, err := kv.Resolve(ctx, CredentialRecord{Kind: KindSSHPassword, ExternalRef: "oversize-secret"}); err == nil || !strings.Contains(err.Error(), "security limit") {
		t.Fatalf("expected oversize Key Vault response rejection, got %v", err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}
