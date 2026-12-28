package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	oidcStateCookie    = "sliprail_oidc_state"
	oidcNonceCookie    = "sliprail_oidc_nonce"
	oidcVerifierCookie = "sliprail_oidc_pkce"
	oidcReturnCookie   = "sliprail_oidc_return"
)

var (
	// ErrOIDCTenantMismatch indicates an OIDC ID token came from an unpermitted Entra/OIDC tenant.
	ErrOIDCTenantMismatch = errors.New("OIDC tenant ID is not permitted for this Sliprail instance")
	// ErrOIDCMFARequired indicates SLIPRAIL_OIDC_REQUIRE_MFA is active and the ID token did not assert MFA in amr.
	ErrOIDCMFARequired = errors.New("OIDC ID token did not assert multi-factor authentication (amr)")
	// ErrOIDCMFAUnknown indicates the same setting, and a provider that does not say at all how the person signed in.
	ErrOIDCMFAUnknown = errors.New("the ID token has no amr claim, which SLIPRAIL_OIDC_REQUIRE_MFA needs. Tell the identity provider to include it")
	// ErrOIDCEmailUnverified indicates the OIDC provider explicitly asserted email_verified=false.
	ErrOIDCEmailUnverified = errors.New("OIDC ID token reports an unverified email address (email_verified=false)")
	// ErrOIDCRefused indicates that the provider itself did not let the person in, for example because they cancelled, or
	// are not assigned to the application.
	ErrOIDCRefused = errors.New("OIDC provider returned error")
	// ErrOIDCExpired indicates a sign-in that this browser did not start, or that took too long.
	ErrOIDCExpired = errors.New("the sign-in took too long, or was not started in this browser")
	// ErrOIDCSubjectMismatch indicates an OIDC token attempted to sign into an email already bound to a different subject or tenant.
	ErrOIDCSubjectMismatch = errors.New("OIDC subject or tenant does not match the existing bound account")
)

// OIDCIdentity holds verified identity claims extracted from an Entra ID or OIDC ID token.
type OIDCIdentity struct {
	Subject       string
	ObjectID      string
	TenantID      string
	Email         string
	DisplayName   string
	Groups        []string
	GroupsLeftOut bool // the person is in too many groups for the token
	Roles         []string
	AMR           []string
	MFAVerified   bool
	Role          Role
}

// OIDCClient performs Authorization Code + PKCE (S256) login against Entra ID or generic OIDC providers.
type OIDCClient struct {
	cfg          config.OIDCConfig
	cookieSecure bool
	httpClient   *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauthCfg *oauth2.Config
}

// NewOIDCClient creates a lazily initialised OIDC client.
func NewOIDCClient(cfg config.OIDCConfig, cookieSecure bool, httpClient *http.Client) *OIDCClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &OIDCClient{
		cfg:          cfg,
		cookieSecure: cookieSecure,
		httpClient:   httpClient,
	}
}

func (c *OIDCClient) ensureInitialised(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil && c.verifier != nil && c.oauthCfg != nil {
		return c.oauthCfg, c.verifier, nil
	}
	if c.httpClient != nil {
		ctx = oidc.ClientContext(ctx, c.httpClient)
	}
	provider, err := oidc.NewProvider(ctx, c.cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("discover OIDC provider %q: %s", sanitiseOIDCURL(c.cfg.Issuer), sanitiseOIDCUpstreamError(err))
	}
	scopes := c.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	c.provider = provider
	c.verifier = provider.Verifier(&oidc.Config{
		ClientID: c.cfg.ClientID,
	})
	c.oauthCfg = &oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		RedirectURL:  c.cfg.RedirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       scopes,
	}
	return c.oauthCfg, c.verifier, nil
}

func (c *OIDCClient) callbackCookiePath() string {
	if raw := strings.TrimSpace(c.cfg.RedirectURL); raw != "" {
		if u, err := url.Parse(raw); err == nil && strings.HasPrefix(u.Path, "/") && u.Path != "" {
			return u.Path
		}
	}
	return "/api/v1/auth/oidc/callback"
}

// BeginAuth starts an OIDC Authorization Code + PKCE flow and returns the redirect URL.
func (c *OIDCClient) BeginAuth(ctx context.Context, w http.ResponseWriter) (string, error) {
	oauthCfg, _, err := c.ensureInitialised(ctx)
	if err != nil {
		return "", err
	}
	state, err := randomURLToken(24)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLToken(24)
	if err != nil {
		return "", err
	}
	codeVerifier, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	challengeSum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	cookiePath := c.callbackCookiePath()
	setShortCookie(w, oidcStateCookie, state, cookiePath, c.cookieSecure)
	setShortCookie(w, oidcNonceCookie, nonce, cookiePath, c.cookieSecure)
	setShortCookie(w, oidcVerifierCookie, codeVerifier, cookiePath, c.cookieSecure)

	authURL := oauthCfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return authURL, nil
}

// consolePage matches the pages of the console, as they appear in a link: /?tab=requests
var consolePage = regexp.MustCompile(`^/\?[A-Za-z0-9=&%._~@+-]{1,500}$`)

// RememberPage keeps the page that someone wanted to open until they have signed in. Anything that is not a page of the
// console is ignored, so a link cannot send people to another site.
func (c *OIDCClient) RememberPage(w http.ResponseWriter, page string) {
	if page = ConsolePage(page); page == "/" {
		clearShortCookie(w, oidcReturnCookie, c.callbackCookiePath(), c.cookieSecure) // it can be left from a try that was not finished
		return
	}
	setShortCookie(w, oidcReturnCookie, base64.RawURLEncoding.EncodeToString([]byte(page)), c.callbackCookiePath(), c.cookieSecure)
}

// PageAfterSignIn returns the page that RememberPage has kept, and forgets it.
func (c *OIDCClient) PageAfterSignIn(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie(oidcReturnCookie)
	if err != nil {
		return "/"
	}
	clearShortCookie(w, oidcReturnCookie, c.callbackCookiePath(), c.cookieSecure)
	page, _ := base64.RawURLEncoding.DecodeString(cookie.Value)
	return ConsolePage(string(page))
}

// ConsolePage returns an address if it is a page of the console, and otherwise the first page.
func ConsolePage(address string) string {
	if consolePage.MatchString(address) {
		return address
	}
	return "/"
}

// HandleCallback validates state/nonce/PKCE, exchanges the code, and verifies the ID token.
func (c *OIDCClient) HandleCallback(ctx context.Context, w http.ResponseWriter, r *http.Request) (OIDCIdentity, error) {
	cookiePath := c.callbackCookiePath()
	defer func() {
		clearShortCookie(w, oidcStateCookie, cookiePath, c.cookieSecure)
		clearShortCookie(w, oidcNonceCookie, cookiePath, c.cookieSecure)
		clearShortCookie(w, oidcVerifierCookie, cookiePath, c.cookieSecure)
	}()

	oauthCfg, verifier, err := c.ensureInitialised(ctx)
	if err != nil {
		return OIDCIdentity{}, err
	}

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		cleanErr := sanitiseOIDCQueryValue(errParam, 80)
		cleanDesc := sanitiseOIDCQueryValue(r.URL.Query().Get("error_description"), 200)
		return OIDCIdentity{}, fmt.Errorf("%w %q: %s", ErrOIDCRefused, cleanErr, cleanDesc)
	}

	stateCookie, err := r.Cookie(oidcStateCookie)
	presentedState := r.URL.Query().Get("state")
	if err != nil || stateCookie.Value == "" || subtle.ConstantTimeCompare([]byte(presentedState), []byte(stateCookie.Value)) != 1 {
		return OIDCIdentity{}, fmt.Errorf("OIDC state mismatch: %w", ErrOIDCExpired)
	}
	nonceCookie, err := r.Cookie(oidcNonceCookie)
	if err != nil || nonceCookie.Value == "" {
		return OIDCIdentity{}, fmt.Errorf("OIDC nonce cookie missing: %w", ErrOIDCExpired)
	}
	verifierCookie, err := r.Cookie(oidcVerifierCookie)
	if err != nil || verifierCookie.Value == "" {
		return OIDCIdentity{}, fmt.Errorf("OIDC PKCE verifier cookie missing: %w", ErrOIDCExpired)
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		return OIDCIdentity{}, errors.New("OIDC authorisation code missing")
	}
	if len(code) > 4096 || containsControlChars(code) {
		return OIDCIdentity{}, errors.New("OIDC authorisation code is malformed")
	}

	exchangeCtx := ctx
	baseClient := c.httpClient
	if baseClient == nil {
		baseClient = &http.Client{Timeout: 10 * time.Second}
	}
	noRedirectClient := *baseClient
	noRedirectClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	exchangeCtx = context.WithValue(exchangeCtx, oauth2.HTTPClient, &noRedirectClient)
	oauthToken, err := oauthCfg.Exchange(
		exchangeCtx,
		code,
		oauth2.SetAuthURLParam("code_verifier", verifierCookie.Value),
	)
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("exchange OIDC authorisation code: %s", sanitiseOIDCUpstreamError(err))
	}

	rawIDToken, ok := oauthToken.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return OIDCIdentity{}, errors.New("OIDC token response missing id_token")
	}
	verifyCtx := ctx
	if c.httpClient != nil {
		verifyCtx = oidc.ClientContext(verifyCtx, c.httpClient)
	}
	idToken, err := verifier.Verify(verifyCtx, rawIDToken)
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonceCookie.Value)) != 1 {
		return OIDCIdentity{}, errors.New("OIDC nonce mismatch")
	}

	var claims struct {
		Subject           string         `json:"sub"`
		ObjectID          string         `json:"oid"`
		TenantID          string         `json:"tid"`
		Email             string         `json:"email"`
		EmailVerified     *bool          `json:"email_verified"`
		PreferredUsername string         `json:"preferred_username"`
		UPN               string         `json:"upn"`
		Name              string         `json:"name"`
		Groups            claimList      `json:"groups"`
		ClaimNames        map[string]any `json:"_claim_names"` // Entra lists a claim here that is too long for the token
		Roles             claimList      `json:"roles"`
		AMR               claimList      `json:"amr"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return OIDCIdentity{}, fmt.Errorf("parse OIDC ID token claims: %w", err)
	}

	if claims.EmailVerified != nil && !*claims.EmailVerified {
		return OIDCIdentity{}, ErrOIDCEmailUnverified
	}

	if claims.TenantID != "" && (len([]rune(claims.TenantID)) > 128 || containsControlChars(claims.TenantID)) {
		return OIDCIdentity{}, errors.New("OIDC ID token tenant claim is malformed")
	}
	if claims.ObjectID != "" && (len([]rune(claims.ObjectID)) > 128 || containsControlChars(claims.ObjectID)) {
		return OIDCIdentity{}, errors.New("OIDC ID token object ID claim is malformed")
	}

	if allowedTenant := strings.TrimSpace(c.cfg.AllowedTenantID); allowedTenant != "" {
		if !strings.EqualFold(strings.TrimSpace(claims.TenantID), allowedTenant) {
			return OIDCIdentity{}, fmt.Errorf("%w (got %q)", ErrOIDCTenantMismatch, sanitiseOIDCQueryValue(claims.TenantID, 64))
		}
	}

	mfaVerified := hasMFAClaim(claims.AMR)
	if c.cfg.RequireMFA && len(claims.AMR) == 0 {
		return OIDCIdentity{}, ErrOIDCMFAUnknown
	}
	if c.cfg.RequireMFA && !mfaVerified {
		return OIDCIdentity{}, fmt.Errorf("%w (amr=%v)", ErrOIDCMFARequired, claims.AMR)
	}

	email := strings.ToLower(firstNonEmpty(claims.Email, claims.PreferredUsername, claims.UPN))
	subject := firstNonEmpty(claims.ObjectID, claims.Subject)
	if email == "" || subject == "" {
		return OIDCIdentity{}, errors.New("OIDC ID token missing required subject or email claim")
	}
	if len([]rune(email)) > 254 || containsControlChars(email) {
		return OIDCIdentity{}, errors.New("OIDC ID token email claim is malformed")
	}
	if len([]rune(subject)) > 256 || containsControlChars(subject) {
		return OIDCIdentity{}, errors.New("OIDC ID token subject claim is malformed")
	}

	return OIDCIdentity{
		Subject:       subject,
		ObjectID:      strings.TrimSpace(claims.ObjectID),
		TenantID:      strings.TrimSpace(claims.TenantID),
		Email:         email,
		DisplayName:   firstNonEmpty(sanitiseOIDCQueryValue(claims.Name, 120), email),
		Groups:        claims.Groups,
		GroupsLeftOut: claims.ClaimNames["groups"] != nil,
		Roles:         claims.Roles,
		AMR:           claims.AMR,
		MFAVerified:   mfaVerified,
		Role:          c.mapRole(claims.Groups, claims.Roles),
	}, nil
}

// claimList is a claim with a list of names. Some providers send a single name without a list, or something else in it that is not
// a name.
type claimList []string

func (l *claimList) UnmarshalJSON(raw []byte) error {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	values, isList := value.([]any)
	if !isList {
		values = []any{value}
	}
	*l = nil
	for _, v := range values {
		if name, ok := v.(string); ok && strings.TrimSpace(name) != "" {
			*l = append(*l, name)
		}
	}
	return nil
}

// amrFactors says what each method of the amr claim proves: something that the person knows, has, or is. The names are from
// RFC 8176 and from Microsoft Entra ID. "rsa" and "x509" are not here, because Entra sends them for the certificate of a computer too.
var amrFactors = map[string]string{
	"pwd": "knows", "pin": "knows", "kba": "knows",
	"otp": "has", "totp": "has", "hotp": "has", "sms": "has", "tel": "has", "emailotp": "has", "hwk": "has", "swk": "has", "pop": "has",
	"face": "is", "fpt": "is", "iris": "is", "retina": "is", "vbm": "is",
}

// hasMFAClaim reports whether someone signed in with more than one factor. Either the provider says so, or the method always needs
// two, or there are two of different kinds. A one-time code alone is only one factor.
func hasMFAClaim(amr []string) bool {
	kinds := map[string]bool{}
	for _, method := range amr {
		switch method = strings.ToLower(strings.TrimSpace(method)); method {
		case "mfa", "ngcmfa", "mca", "multipleauthn", "http://schemas.microsoft.com/claims/multipleauthn", "fido", "passkey", "sc":
			return true
		}
		if kind := amrFactors[method]; kind != "" {
			kinds[kind] = true
		}
	}
	return len(kinds) > 1
}

// mapRole returns the role for someone's groups and app roles. The names in the settings can be either. The built-in
// names, such as "sliprail.admin", only count as app roles, which are defined for this application. A group called
// "admin" can belong to anything.
func (c *OIDCClient) mapRole(groups, roles []string) Role {
	has := func(list []string, name string) bool {
		name = strings.TrimSpace(name)
		return name != "" && slices.ContainsFunc(list, func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), name) })
	}
	for _, r := range []struct {
		role       Role
		configured string
	}{{RoleAdmin, c.cfg.AdminGroup}, {RoleApprover, c.cfg.ApproverGroup}, {RoleAuditor, c.cfg.AuditorGroup}} {
		if has(groups, r.configured) || has(roles, r.configured) || has(roles, string(r.role)) || has(roles, "sliprail."+string(r.role)) {
			return r.role
		}
	}
	return RoleOperator
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	defer vault.ZeroBytes(b)
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func setShortCookie(w http.ResponseWriter, name, value, path string, secure bool) {
	if path == "" {
		path = "/api/v1/auth/oidc/callback"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   300,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearShortCookie(w http.ResponseWriter, name, path string, secure bool) {
	if path == "" {
		path = "/api/v1/auth/oidc/callback"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func sanitiseOIDCQueryValue(s string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(s) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
		if count >= maxRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitiseOIDCURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

func sanitiseOIDCUpstreamError(err error) string {
	if err == nil {
		return ""
	}
	var retErr *oauth2.RetrieveError
	if errors.As(err, &retErr) {
		status := 0
		if retErr.Response != nil {
			status = retErr.Response.StatusCode
		}
		code := sanitiseOIDCQueryValue(retErr.ErrorCode, 64)
		if status > 0 && code != "" {
			text := fmt.Sprintf("token endpoint HTTP %d (%s)", status, code)
			if code == "invalid_client" || code == "unauthorized_client" {
				text += ". Check SLIPRAIL_OIDC_CLIENT_ID and SLIPRAIL_OIDC_CLIENT_SECRET. A secret can also have expired"
			}
			return text
		}
		if status > 0 {
			return fmt.Sprintf("token endpoint HTTP %d", status)
		}
		if code != "" {
			return fmt.Sprintf("token endpoint error (%s)", code)
		}
		return "token endpoint rejected exchange"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		op := sanitiseOIDCQueryValue(urlErr.Op, 32)
		if op == "" {
			op = "request"
		}
		inner := ""
		if urlErr.Err != nil {
			inner = sanitiseOIDCQueryValue(urlErr.Err.Error(), 160)
		}
		return fmt.Sprintf("%s %s: %s", op, sanitiseOIDCURL(urlErr.URL), inner)
	}
	return sanitiseOIDCQueryValue(err.Error(), 240)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
