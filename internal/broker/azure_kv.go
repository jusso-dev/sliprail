package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	azureKeyVaultAPIVersion = "7.4"
	maxEntraTokenRespBytes  = 64 * 1024
	maxKeyVaultRespBytes    = 256 * 1024
)

// TokenSource acquires OAuth2 access tokens for Azure Key Vault REST API requests.
type TokenSource interface {
	AccessToken(ctx context.Context) (string, error)
}

// InvalidatableTokenSource optionally allows clearing a cached token after an upstream 401 response.
type InvalidatableTokenSource interface {
	Invalidate()
}

// EntraClientCredentialsTokenSource exchanges Entra ID service principal credentials
// for an Azure Key Vault bearer token and caches it until shortly before expiry.
type EntraClientCredentialsTokenSource struct {
	TenantID      string
	ClientID      string
	ClientSecret  string
	TokenEndpoint string // Optional override for testing or sovereign clouds.
	HTTPClient    *http.Client

	mu          sync.Mutex
	refreshMu   sync.Mutex
	generation  uint64
	cachedToken string
	expiresAt   time.Time
}

// Invalidate clears any cached OAuth2 access token so the next request mints a fresh token.
func (s *EntraClientCredentialsTokenSource) Invalidate() {
	s.mu.Lock()
	s.generation++
	s.cachedToken = ""
	s.expiresAt = time.Time{}
	s.mu.Unlock()
}

func (s *EntraClientCredentialsTokenSource) AccessToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.cachedToken != "" && time.Now().Add(60*time.Second).Before(s.expiresAt) {
		tok := s.cachedToken
		s.mu.Unlock()
		return tok, nil
	}
	s.mu.Unlock()

	if s.ClientID == "" || s.ClientSecret == "" || (s.TenantID == "" && s.TokenEndpoint == "") {
		return "", errors.New("azure key vault credentials are not configured (set SLIPRAIL_AZURE_TENANT_ID, SLIPRAIL_AZURE_CLIENT_ID, SLIPRAIL_AZURE_CLIENT_SECRET)")
	}
	if hasControlChar(s.TenantID) || hasControlChar(s.TokenEndpoint) {
		return "", errors.New("azure key vault tenant_id or token endpoint contains invalid control characters")
	}

	// Deduplicate concurrent cold/expired token refreshes while keeping Invalidate() non-blocking.
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	s.mu.Lock()
	if s.cachedToken != "" && time.Now().Add(60*time.Second).Before(s.expiresAt) {
		tok := s.cachedToken
		s.mu.Unlock()
		return tok, nil
	}
	gen := s.generation
	s.mu.Unlock()

	endpoint := s.TokenEndpoint
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(s.TenantID))
	}

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.ClientID},
		"client_secret": {s.ClientSecret},
		"scope":         {"https://vault.azure.net/.default"},
	}

	formBytes := []byte(form.Encode())
	defer vault.ZeroBytes(formBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(formBytes))
	if err != nil {
		return "", fmt.Errorf("create Entra token request: %w", sanitiseBrokerURLError(err))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	baseClient := s.HTTPClient
	if baseClient == nil {
		baseClient = &http.Client{Timeout: 10 * time.Second}
	}
	client := *baseClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request Entra token: %w", sanitiseBrokerURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", fmt.Errorf("Entra token endpoint returned redirect (HTTP %d); redirects are blocked to protect client credentials", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEntraTokenRespBytes+1))
	if err != nil {
		vault.ZeroBytes(body)
		return "", fmt.Errorf("read Entra token response: %w", err)
	}
	defer vault.ZeroBytes(body)
	if len(body) > maxEntraTokenRespBytes {
		return "", fmt.Errorf("Entra token response exceeded %d-byte security limit", maxEntraTokenRespBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Entra token endpoint returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode Entra token response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", errors.New("Entra token response missing access_token")
	}

	ttl := time.Duration(parsed.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	s.mu.Lock()
	if s.generation == gen {
		s.cachedToken = parsed.AccessToken
		s.expiresAt = time.Now().Add(ttl)
	}
	s.mu.Unlock()

	return parsed.AccessToken, nil
}

// kvSecretResponse mirrors the Azure Key Vault Secrets REST API v7.4 response shape.
type kvSecretResponse struct {
	ID          string `json:"id"`
	Value       string `json:"value"`
	ContentType string `json:"contentType"`
}

// AzureKeyVaultProvider fetches secrets directly from Azure Key Vault at session connect time.
type AzureKeyVaultProvider struct {
	DefaultVaultURL string
	TokenSource     TokenSource
	HTTPClient      *http.Client
}

func (p *AzureKeyVaultProvider) Type() ProviderType {
	return ProviderAzureKeyVault
}

// Resolve retrieves a secret from Azure Key Vault and maps it to a Sliprail SecretPayload.
func (p *AzureKeyVaultProvider) Resolve(ctx context.Context, rec CredentialRecord) (*SecretPayload, error) {
	kvResp, err := p.fetchSecret(ctx, rec.ExternalRef)
	if err != nil {
		return nil, err
	}
	return mapPlainOrJSONSecret(rec, kvResp.Value)
}

func (p *AzureKeyVaultProvider) fetchSecret(ctx context.Context, externalRef string) (*kvSecretResponse, error) {
	secretURL, err := buildKeyVaultSecretURL(p.DefaultVaultURL, externalRef)
	if err != nil {
		return nil, err
	}
	if p.TokenSource == nil {
		return nil, errors.New("azure key vault token source is not configured")
	}

	// Retry once on HTTP 401 after invalidating a stale cached Entra token.
	for attempt := 0; attempt < 2; attempt++ {
		token, err := p.TokenSource.AccessToken(ctx)
		if err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, secretURL, nil)
		if err != nil {
			return nil, fmt.Errorf("build Key Vault request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		client := p.httpClientNoRedirects()
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("query Azure Key Vault: %w", sanitiseBrokerURLError(err))
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxKeyVaultRespBytes+1))
		resp.Body.Close()
		if readErr != nil {
			vault.ZeroBytes(body)
			return nil, fmt.Errorf("read Key Vault response: %w", readErr)
		}
		if len(body) > maxKeyVaultRespBytes {
			vault.ZeroBytes(body)
			return nil, fmt.Errorf("Azure Key Vault response exceeded %d-byte security limit", maxKeyVaultRespBytes)
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			vault.ZeroBytes(body)
			if inv, ok := p.TokenSource.(InvalidatableTokenSource); ok {
				inv.Invalidate()
				continue
			}
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			vault.ZeroBytes(body)
			return nil, fmt.Errorf("Azure Key Vault returned unexpected redirect (HTTP %d); redirects are blocked to protect bearer tokens", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusNotFound {
			vault.ZeroBytes(body)
			return nil, errors.New("secret not found in Azure Key Vault")
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			vault.ZeroBytes(body)
			return nil, fmt.Errorf("Azure Key Vault denied access (HTTP %d)", resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			vault.ZeroBytes(body)
			return nil, fmt.Errorf("Azure Key Vault returned HTTP %d", resp.StatusCode)
		}

		var parsed kvSecretResponse
		err = json.Unmarshal(body, &parsed)
		vault.ZeroBytes(body)
		if err != nil {
			return nil, fmt.Errorf("decode Key Vault secret response: %w", err)
		}
		if parsed.Value == "" {
			return nil, errors.New("Key Vault secret value is empty")
		}
		return &parsed, nil
	}
	return nil, errors.New("Azure Key Vault authentication failed after token refresh")
}

func (p *AzureKeyVaultProvider) httpClientNoRedirects() *http.Client {
	base := p.HTTPClient
	if base == nil {
		return &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cp := *base
	cp.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func isAllowedKeyVaultURL(u *url.URL, defaultVaultURL string) bool {
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	// If an explicit SLIPRAIL_KEYRING_VAULT_URL is configured (including private endpoints or test harnesses),
	// always allow requests matching its exact scheme and host.
	if defRaw := strings.TrimSpace(defaultVaultURL); defRaw != "" {
		if defU, err := url.Parse(defRaw); err == nil && defU.Host != "" {
			if strings.EqualFold(u.Scheme, defU.Scheme) && strings.EqualFold(u.Host, defU.Host) {
				return true
			}
		}
	}
	// Otherwise require HTTPS strictly on port 443 to single-label official Azure Key Vault domains to prevent bearer-token SSRF.
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	for _, suffix := range []string{".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net"} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			vaultName := strings.TrimSuffix(host, suffix)
			if vaultName != "" && !strings.Contains(vaultName, ".") && !strings.HasPrefix(vaultName, "-") && !strings.HasSuffix(vaultName, "-") {
				return true
			}
		}
	}
	return false
}

func buildKeyVaultSecretURL(defaultVaultURL, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("external_ref is empty")
	}
	if hasControlChar(ref) {
		return "", fmt.Errorf("invalid Key Vault secret reference %q: contains control characters", ref)
	}

	var rawURL string
	if strings.Contains(ref, "://") {
		rawURL = ref
	} else {
		base := strings.TrimRight(strings.TrimSpace(defaultVaultURL), "/")
		if base == "" {
			return "", errors.New("external_ref must be a full Key Vault secret URL or SLIPRAIL_KEYRING_VAULT_URL must be configured")
		}
		if strings.ContainsAny(ref, "?#\\\r\n \t") {
			return "", fmt.Errorf("invalid Key Vault secret reference %q: contains forbidden characters", ref)
		}
		cleanRef := strings.Trim(ref, "/")
		segs := strings.Split(cleanRef, "/")
		if len(segs) == 0 || len(segs) > 2 {
			return "", fmt.Errorf("invalid Key Vault secret reference %q: expected <secret-name> or <secret-name>/<version>", ref)
		}
		escaped := make([]string, len(segs))
		for i, seg := range segs {
			if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
				return "", fmt.Errorf("invalid Key Vault secret reference %q: path traversal is not permitted", ref)
			}
			escaped[i] = url.PathEscape(seg)
		}
		rawURL = base + "/secrets/" + strings.Join(escaped, "/")
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid Key Vault secret reference %q", ref)
	}
	if u.User != nil {
		return "", errors.New("Key Vault URL must not contain embedded userinfo credentials")
	}
	if u.Fragment != "" {
		return "", errors.New("Key Vault URL must not contain a URL fragment")
	}
	if !isAllowedKeyVaultURL(u, defaultVaultURL) {
		return "", fmt.Errorf("Key Vault URL %q is not an allowed HTTPS Azure Key Vault host or configured vault endpoint", u.Host)
	}
	rawPath := strings.ToLower(u.EscapedPath())
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") ||
		strings.Contains(rawPath, "%2e") || strings.Contains(rawPath, "%2f") || strings.Contains(rawPath, "%5c") ||
		!strings.HasPrefix(u.Path, "/secrets/") {
		return "", fmt.Errorf("Key Vault URL path %q must point to a secret under /secrets/<name>", u.Path)
	}
	secretPath := strings.Trim(strings.TrimPrefix(u.Path, "/secrets/"), "/")
	pathSegs := strings.Split(secretPath, "/")
	if secretPath == "" || len(pathSegs) > 2 {
		return "", fmt.Errorf("Key Vault URL path %q must point to /secrets/<name> or /secrets/<name>/<version>", u.Path)
	}
	for _, seg := range pathSegs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("Key Vault URL path %q contains invalid secret segment", u.Path)
		}
	}
	q := u.Query()
	for k := range q {
		if !strings.EqualFold(k, "api-version") {
			return "", fmt.Errorf("Key Vault URL query parameter %q is not permitted", k)
		}
	}
	if q.Get("api-version") == "" {
		q.Set("api-version", azureKeyVaultAPIVersion)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func mapPlainOrJSONSecret(rec CredentialRecord, rawValue string) (*SecretPayload, error) {
	payload := &SecretPayload{
		Username: rec.Username,
	}

	trimmed := strings.TrimSpace(rawValue)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]string
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			if u := obj["username"]; u != "" {
				payload.Username = u
			}
			if d := obj["domain"]; d != "" {
				payload.Domain = d
			}
			if pk := obj["private_key"]; pk != "" {
				payload.PrivateKey = []byte(pk)
			}
			if pp := obj["passphrase"]; pp != "" {
				payload.Passphrase = []byte(pp)
			}
			if pw := obj["password"]; pw != "" {
				payload.Password = []byte(pw)
			}
			if tk := obj["token"]; tk != "" {
				payload.Token = []byte(tk)
			}
			if tk := obj["key"]; tk != "" && len(payload.Token) == 0 {
				payload.Token = []byte(tk)
			}
			if len(payload.PrivateKey) == 0 && len(payload.Password) == 0 && len(payload.Token) == 0 {
				return nil, errors.New("Key Vault JSON secret does not contain a private_key, password, token, or key field")
			}
			return payload, nil
		}
	}

	switch rec.Kind {
	case KindSSHPrivateKey:
		payload.PrivateKey = []byte(rawValue)
	case KindSSHPassword, KindRDPPassword:
		payload.Password = []byte(rawValue)
	case KindCloudToken, KindKubeToken:
		payload.Token = []byte(rawValue)
	default:
		return nil, fmt.Errorf("unsupported credential kind %q", rec.Kind)
	}
	return payload, nil
}

// sanitiseBrokerURLError strips userinfo, query parameters, and non-origin paths from Go *url.Error
// values so custom Entra/Key Vault endpoint query tokens are never surfaced in API errors.
func sanitiseBrokerURLError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	target := "<redacted-endpoint>"
	if u, parseErr := url.Parse(strings.TrimSpace(ue.URL)); parseErr == nil && u.Scheme != "" && u.Host != "" {
		target = u.Scheme + "://" + u.Host + "/<redacted>"
	}
	if ue.Err != nil {
		return fmt.Errorf("%s %q: %s", ue.Op, target, ue.Err.Error())
	}
	return fmt.Errorf("%s %q: request failed", ue.Op, target)
}
