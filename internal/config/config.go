package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AuthMode controls which authentication methods Sliprail accepts.
type AuthMode string

const (
	AuthModeLocal  AuthMode = "local"
	AuthModeOIDC   AuthMode = "oidc"
	AuthModeHybrid AuthMode = "hybrid"
)

// Version is overridden at build time via ldflags when building releases.
var Version = "0.1.0"

// DefaultSessionBanner is presented at the start of every brokered privileged session
// to satisfy Australian ISM-0408 authorised-use and monitoring notification guidance.
const DefaultSessionBanner = "AUTHORISED USE ONLY. Sliprail records this session and logs your commands."

// Default access limits, set to the ISM-1648 (45 days) and ISM-1647 (12 months) maximums.
const (
	DefaultAccessInactivityDays   = 45
	DefaultAccessRevalidationDays = 365

	FrameworkEssentialEight = "essential-eight"
	FrameworkASDEssentials  = "asd-essentials"
)

// Config holds validated runtime configuration for Sliprail.
type Config struct {
	ListenAddr        string
	BaseURL           string
	OrgName           string
	DataResidency     string
	DBPath            string
	RecordingsDir     string
	AuthMode          AuthMode
	DemoMode          bool
	AllowSelfApproval bool
	CookieSecure      bool
	TrustProxy        bool
	TrustedProxyCIDRs []string
	SessionTTL        time.Duration
	// ConsoleIdleTimeout ends a console or CLI sign-in with no user activity (ISM-0428). Zero turns it off.
	ConsoleIdleTimeout time.Duration
	// TimeZone is used for every date shown to people, and for daily totals. Stored times are always UTC.
	TimeZone              *time.Location
	ReaperInterval        time.Duration
	PendingRequestTTL     time.Duration
	SSHIdleTimeout        time.Duration
	SSHKeepaliveInterval  time.Duration
	MaxRecordingBytes     int64
	EncryptRecordings     bool
	MaxConcurrentSessions int
	MaxUserSessions       int
	SSHListenAddr         string
	SSHPublicHost         string
	SSHStrictHostKey      bool
	SessionBanner         string
	TicketPattern         string
	CredentialMaxAgeDays  int
	ComplianceFramework   string // how the evidence report is arranged unless someone asks for another framework
	ComplianceReferences  string // a CSV file with the organisation's own numbers for the controls
	// AccessInactivityDays and AccessRevalidationDays suspend unused or unreviewed accounts
	// (ISM-1648 and ISM-1647). Zero turns the limit off.
	AccessInactivityDays   int
	AccessRevalidationDays int
	GuacdAddr              string
	RDPGatewaySecret       string
	AuditSinkURL           string
	AuditSinkFormat        string
	AuditSinkToken         string
	AuditSinkRequired      bool
	WebhookURL             string
	WebhookFormat          string
	WebhookSecret          string
	WebhookEvents          []string
	SMTPAddr               string
	SMTPFrom               string
	SMTPUsername           string
	SMTPPassword           string
	SMTPSecurity           string // starttls, tls, or off
	MetricsToken           string
	VaultKey               []byte
	VaultKeyFile           string // where the key was read from or written to, if SLIPRAIL_VAULT_KEY is not set
	AuditHMACKey           []byte

	OIDC  OIDCConfig
	Azure AzureConfig

	DemoSSHHost string
	DemoSSHPort int
}

// OIDCConfig holds OpenID Connect (Microsoft Entra ID or generic OIDC) settings.
type OIDCConfig struct {
	Issuer          string
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	AdminGroup      string
	ApproverGroup   string
	AuditorGroup    string
	AllowedTenantID string
	RequireMFA      bool
	Scopes          []string
}

// AzureConfig holds optional credentials for Azure Key Vault and Keyring brokering.
type AzureConfig struct {
	TenantID        string
	ClientID        string
	ClientSecret    string
	KeyringVaultURL string
	TokenEndpoint   string
}

// LoadFromEnv parses configuration from environment variables and applies safe defaults.
func LoadFromEnv() (*Config, error) {
	return Load(os.LookupEnv)
}

// settingsToReplace are the settings that deploy/systemd/sliprail.env.example gives a value such as REPLACE_TENANT_ID.
var settingsToReplace = []string{
	"SLIPRAIL_VAULT_KEY", "SLIPRAIL_AUDIT_HMAC_KEY", "SLIPRAIL_OIDC_ISSUER", "SLIPRAIL_OIDC_CLIENT_ID",
	"SLIPRAIL_OIDC_CLIENT_SECRET", "SLIPRAIL_OIDC_ALLOWED_TENANT_ID", "SLIPRAIL_AUDIT_SINK_TOKEN", "SLIPRAIL_WEBHOOK_SECRET", "SLIPRAIL_METRICS_TOKEN",
}

// Load parses configuration using the supplied lookup function (useful in tests).
func Load(lookup func(string) (string, bool)) (*Config, error) {
	get := func(key, fallback string) string {
		if v, ok := lookup(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return fallback
	}
	getBool := func(key string, fallback bool) (bool, error) {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return fallback, nil
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		return b, nil
	}
	getDuration := func(key string, fallback time.Duration) (time.Duration, error) {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return fallback, nil
		}
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("invalid duration for %s: %w", key, err)
		}
		if d <= 0 {
			return 0, fmt.Errorf("%s must be positive", key)
		}
		return d, nil
	}
	getInt := func(key string, fallback int) (int, error) {
		v, ok := lookup(key)
		if !ok || strings.TrimSpace(v) == "" {
			return fallback, nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("invalid integer for %s: %w", key, err)
		}
		return n, nil
	}

	demoMode, err := getBool("SLIPRAIL_DEMO_MODE", false)
	if err != nil {
		return nil, err
	}
	encryptRecordings, err := getBool("SLIPRAIL_ENCRYPT_RECORDINGS", true)
	if err != nil {
		return nil, err
	}
	allowSelfApproval, err := getBool("SLIPRAIL_ALLOW_SELF_APPROVAL", false)
	if err != nil {
		return nil, err
	}
	cookieSecure, err := getBool("SLIPRAIL_COOKIE_SECURE", false)
	if err != nil {
		return nil, err
	}
	trustProxy, err := getBool("SLIPRAIL_TRUST_PROXY", false)
	if err != nil {
		return nil, err
	}
	auditSinkRequired, err := getBool("SLIPRAIL_AUDIT_SINK_REQUIRED", false)
	if err != nil {
		return nil, err
	}
	oidcRequireMFA, err := getBool("SLIPRAIL_OIDC_REQUIRE_MFA", false)
	if err != nil {
		return nil, err
	}
	sshStrictHostKey, err := getBool("SLIPRAIL_SSH_STRICT_HOST_KEY", false)
	if err != nil {
		return nil, err
	}
	sessionTTL, err := getDuration("SLIPRAIL_SESSION_TTL", 8*time.Hour)
	if err != nil {
		return nil, err
	}
	consoleIdleTimeout := 15 * time.Minute
	if raw := strings.ToLower(get("SLIPRAIL_CONSOLE_IDLE_TIMEOUT", "")); raw == "off" {
		consoleIdleTimeout = 0
	} else if raw != "" {
		consoleIdleTimeout, err = time.ParseDuration(raw)
		if err != nil || consoleIdleTimeout < 2*time.Minute || consoleIdleTimeout > 12*time.Hour {
			return nil, errors.New("SLIPRAIL_CONSOLE_IDLE_TIMEOUT must be between 2m and 12h, or \"off\"")
		}
	}
	timeZone, err := time.LoadLocation(get("SLIPRAIL_TIME_ZONE", "Australia/Sydney"))
	if err != nil || timeZone == time.Local { // a browser cannot tell which zone "Local" is on the server
		return nil, errors.New("SLIPRAIL_TIME_ZONE must be the name of a time zone, such as Australia/Perth")
	}
	reaperInterval, err := getDuration("SLIPRAIL_REAPER_INTERVAL", 5*time.Second)
	if err != nil {
		return nil, err
	}
	sshIdleTimeout, err := getDuration("SLIPRAIL_SSH_IDLE_TIMEOUT", 15*time.Minute)
	if err != nil {
		return nil, err
	}
	sshKeepaliveInterval, err := getDuration("SLIPRAIL_SSH_KEEPALIVE_INTERVAL", 30*time.Second)
	if err != nil {
		return nil, err
	}
	pendingRequestTTL, err := getDuration("SLIPRAIL_PENDING_REQUEST_TTL", 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if pendingRequestTTL < 5*time.Minute {
		return nil, fmt.Errorf("SLIPRAIL_PENDING_REQUEST_TTL must be at least 5m")
	}
	demoSSHPort, err := getInt("SLIPRAIL_DEMO_SSH_PORT", 2222)
	if err != nil {
		return nil, err
	}
	credMaxAgeDays, err := getInt("SLIPRAIL_CREDENTIAL_MAX_AGE_DAYS", 90)
	if err != nil {
		return nil, err
	}
	if credMaxAgeDays < 1 || credMaxAgeDays > 3650 {
		return nil, fmt.Errorf("SLIPRAIL_CREDENTIAL_MAX_AGE_DAYS must be between 1 and 3650")
	}
	accessInactivityDays, err := getInt("SLIPRAIL_ACCESS_INACTIVITY_DAYS", DefaultAccessInactivityDays)
	if err != nil {
		return nil, err
	}
	if accessInactivityDays < 0 || accessInactivityDays > 3650 {
		return nil, fmt.Errorf("SLIPRAIL_ACCESS_INACTIVITY_DAYS must be between 0 (off) and 3650")
	}
	accessRevalidationDays, err := getInt("SLIPRAIL_ACCESS_REVALIDATION_DAYS", DefaultAccessRevalidationDays)
	if err != nil {
		return nil, err
	}
	if accessRevalidationDays < 0 || accessRevalidationDays > 3650 {
		return nil, fmt.Errorf("SLIPRAIL_ACCESS_REVALIDATION_DAYS must be between 0 (off) and 3650")
	}
	maxRecordingBytes := int64(64 * 1024 * 1024)
	if rawMaxRec, ok := lookup("SLIPRAIL_MAX_RECORDING_BYTES"); ok && strings.TrimSpace(rawMaxRec) != "" {
		parsed, parseErr := strconv.ParseInt(strings.TrimSpace(rawMaxRec), 10, 64)
		if parseErr != nil || parsed <= 0 {
			return nil, fmt.Errorf("invalid SLIPRAIL_MAX_RECORDING_BYTES %q: must be a positive integer", rawMaxRec)
		}
		maxRecordingBytes = parsed
	}
	maxConcurrentSessions, err := getInt("SLIPRAIL_MAX_CONCURRENT_SESSIONS", 50)
	if err != nil {
		return nil, err
	}
	if maxConcurrentSessions < 0 {
		return nil, fmt.Errorf("SLIPRAIL_MAX_CONCURRENT_SESSIONS must be >= 0")
	}
	maxUserSessions, err := getInt("SLIPRAIL_MAX_USER_SESSIONS", 5)
	if err != nil {
		return nil, err
	}
	if maxUserSessions < 0 {
		return nil, fmt.Errorf("SLIPRAIL_MAX_USER_SESSIONS must be >= 0")
	}

	baseURL := strings.TrimRight(get("SLIPRAIL_BASE_URL", "http://localhost:8080"), "/")
	authMode := AuthMode(strings.ToLower(get("SLIPRAIL_AUTH_MODE", string(AuthModeLocal))))
	switch authMode {
	case AuthModeLocal, AuthModeOIDC, AuthModeHybrid:
	default:
		return nil, fmt.Errorf("unsupported SLIPRAIL_AUTH_MODE %q (expected local, oidc, or hybrid)", authMode)
	}
	for _, key := range settingsToReplace {
		if strings.Contains(get(key, ""), "REPLACE_") && (authMode != AuthModeLocal || !strings.Contains(key, "_OIDC_")) {
			return nil, fmt.Errorf("%s still has the value from the example, so replace it or delete the line", key)
		}
	}

	dbPath := get("SLIPRAIL_DB_PATH", "./data/sliprail.db")
	recordingsDir := get("SLIPRAIL_RECORDINGS_DIR", "./data/recordings")

	var vaultKey []byte
	if rawKey := get("SLIPRAIL_VAULT_KEY", ""); rawKey != "" {
		decoded, err := decodeKey32(rawKey)
		if err != nil {
			return nil, fmt.Errorf("invalid SLIPRAIL_VAULT_KEY: %w", err)
		}
		vaultKey = decoded
	}

	var auditHMACKey []byte
	if rawHMAC := get("SLIPRAIL_AUDIT_HMAC_KEY", ""); rawHMAC != "" {
		decoded, err := base64.StdEncoding.DecodeString(rawHMAC)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(rawHMAC)
		}
		if err != nil || len(decoded) < 16 {
			for i := range decoded {
				decoded[i] = 0
			}
			return nil, errors.New("SLIPRAIL_AUDIT_HMAC_KEY must be base64 encoded and at least 16 bytes")
		}
		auditHMACKey = decoded
	}

	oidcScopesRaw := get("SLIPRAIL_OIDC_SCOPES", "openid profile email")
	oidcScopes := strings.Fields(oidcScopesRaw)

	sessionBanner := DefaultSessionBanner
	if rawBanner, ok := lookup("SLIPRAIL_SESSION_BANNER"); ok && strings.TrimSpace(rawBanner) != "" {
		trimmed := strings.TrimSpace(rawBanner)
		switch strings.ToLower(trimmed) {
		case "off", "none", "false":
			sessionBanner = ""
		default:
			sessionBanner = strings.ReplaceAll(trimmed, `\n`, "\n")
		}
	}

	ticketPattern := get("SLIPRAIL_TICKET_PATTERN", "")
	if ticketPattern != "" {
		if len(ticketPattern) > 256 {
			return nil, errors.New("SLIPRAIL_TICKET_PATTERN must be 256 characters or fewer")
		}
		if _, err := regexp.Compile(ticketPattern); err != nil {
			return nil, fmt.Errorf("invalid SLIPRAIL_TICKET_PATTERN regex: %w", err)
		}
	}

	framework := strings.ToLower(get("SLIPRAIL_COMPLIANCE_FRAMEWORK", FrameworkEssentialEight))
	if framework != FrameworkEssentialEight && framework != FrameworkASDEssentials {
		return nil, fmt.Errorf("unsupported SLIPRAIL_COMPLIANCE_FRAMEWORK %q (expected %s or %s)", framework, FrameworkEssentialEight, FrameworkASDEssentials)
	}

	trustedProxyRaw := get("SLIPRAIL_TRUSTED_PROXY_CIDRS", "")
	trustedProxyCIDRs := splitCSV(trustedProxyRaw)
	if trustedProxyRaw != "" && len(trustedProxyCIDRs) == 0 {
		return nil, errors.New("SLIPRAIL_TRUSTED_PROXY_CIDRS must contain at least one valid CIDR prefix or IP address when set")
	}

	cfg := &Config{
		ListenAddr:             get("SLIPRAIL_LISTEN_ADDR", ":8080"),
		BaseURL:                baseURL,
		OrgName:                get("SLIPRAIL_ORG_NAME", "Your organisation"),
		DataResidency:          get("SLIPRAIL_DATA_RESIDENCY", "Australia, self-hosted"),
		DBPath:                 dbPath,
		RecordingsDir:          recordingsDir,
		AuthMode:               authMode,
		DemoMode:               demoMode,
		AllowSelfApproval:      allowSelfApproval,
		CookieSecure:           cookieSecure,
		TrustProxy:             trustProxy,
		TrustedProxyCIDRs:      trustedProxyCIDRs,
		SessionTTL:             sessionTTL,
		ConsoleIdleTimeout:     consoleIdleTimeout,
		TimeZone:               timeZone,
		ReaperInterval:         reaperInterval,
		PendingRequestTTL:      pendingRequestTTL,
		SSHIdleTimeout:         sshIdleTimeout,
		SSHKeepaliveInterval:   sshKeepaliveInterval,
		MaxRecordingBytes:      maxRecordingBytes,
		EncryptRecordings:      encryptRecordings,
		MaxConcurrentSessions:  maxConcurrentSessions,
		MaxUserSessions:        maxUserSessions,
		SSHListenAddr:          get("SLIPRAIL_SSH_LISTEN_ADDR", ""),
		SSHPublicHost:          get("SLIPRAIL_SSH_PUBLIC_HOST", ""),
		SSHStrictHostKey:       sshStrictHostKey,
		SessionBanner:          sessionBanner,
		TicketPattern:          ticketPattern,
		CredentialMaxAgeDays:   credMaxAgeDays,
		ComplianceFramework:    framework,
		ComplianceReferences:   get("SLIPRAIL_COMPLIANCE_REFERENCES", ""),
		AccessInactivityDays:   accessInactivityDays,
		AccessRevalidationDays: accessRevalidationDays,
		GuacdAddr:              get("SLIPRAIL_GUACD_ADDR", ""),
		RDPGatewaySecret:       get("SLIPRAIL_RDP_GATEWAY_SECRET", ""),
		AuditSinkURL:           get("SLIPRAIL_AUDIT_SINK_URL", ""),
		AuditSinkFormat:        strings.ToLower(get("SLIPRAIL_AUDIT_SINK_FORMAT", "jsonl")),
		AuditSinkToken:         get("SLIPRAIL_AUDIT_SINK_TOKEN", ""),
		AuditSinkRequired:      auditSinkRequired,
		WebhookURL:             get("SLIPRAIL_WEBHOOK_URL", ""),
		WebhookFormat:          strings.ToLower(get("SLIPRAIL_WEBHOOK_FORMAT", "json")),
		WebhookSecret:          get("SLIPRAIL_WEBHOOK_SECRET", ""),
		WebhookEvents:          splitCSV(get("SLIPRAIL_WEBHOOK_EVENTS", "")),
		SMTPAddr:               get("SLIPRAIL_SMTP_ADDR", ""),
		SMTPFrom:               get("SLIPRAIL_SMTP_FROM", ""),
		SMTPUsername:           get("SLIPRAIL_SMTP_USERNAME", ""),
		SMTPPassword:           get("SLIPRAIL_SMTP_PASSWORD", ""),
		SMTPSecurity:           strings.ToLower(get("SLIPRAIL_SMTP_SECURITY", "starttls")),
		MetricsToken:           get("SLIPRAIL_METRICS_TOKEN", ""),
		VaultKey:               vaultKey,
		AuditHMACKey:           auditHMACKey,
		OIDC: OIDCConfig{
			Issuer:          get("SLIPRAIL_OIDC_ISSUER", ""),
			ClientID:        get("SLIPRAIL_OIDC_CLIENT_ID", ""),
			ClientSecret:    get("SLIPRAIL_OIDC_CLIENT_SECRET", ""),
			RedirectURL:     get("SLIPRAIL_OIDC_REDIRECT_URL", baseURL+"/api/v1/auth/oidc/callback"),
			AdminGroup:      get("SLIPRAIL_OIDC_ADMIN_GROUP", "sliprail-admins"),
			ApproverGroup:   get("SLIPRAIL_OIDC_APPROVER_GROUP", "sliprail-approvers"),
			AuditorGroup:    get("SLIPRAIL_OIDC_AUDITOR_GROUP", "sliprail-auditors"),
			AllowedTenantID: get("SLIPRAIL_OIDC_ALLOWED_TENANT_ID", ""),
			RequireMFA:      oidcRequireMFA,
			Scopes:          oidcScopes,
		},
		Azure: AzureConfig{
			TenantID:        get("SLIPRAIL_AZURE_TENANT_ID", ""),
			ClientID:        get("SLIPRAIL_AZURE_CLIENT_ID", ""),
			ClientSecret:    get("SLIPRAIL_AZURE_CLIENT_SECRET", ""),
			KeyringVaultURL: strings.TrimRight(get("SLIPRAIL_KEYRING_VAULT_URL", ""), "/"),
			TokenEndpoint:   get("SLIPRAIL_AZURE_TOKEN_ENDPOINT", ""),
		},
		DemoSSHHost: get("SLIPRAIL_DEMO_SSH_HOST", "127.0.0.1"),
		DemoSSHPort: demoSSHPort,
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate verifies required fields for the selected authentication mode.
func (c *Config) Validate() error {
	if err := validateHostPort("SLIPRAIL_LISTEN_ADDR", c.ListenAddr); err != nil {
		return err
	}
	if c.SSHListenAddr != "" {
		if err := validateHostPort("SLIPRAIL_SSH_LISTEN_ADDR", c.SSHListenAddr); err != nil {
			return err
		}
	}
	if c.SSHPublicHost != "" {
		for _, r := range c.SSHPublicHost {
			if r <= 0x20 || r == 0x7f || strings.ContainsRune(";|&`$'\"<>\\", r) {
				return errors.New("invalid SLIPRAIL_SSH_PUBLIC_HOST: must be a valid hostname or IP address without whitespace or shell metacharacters")
			}
		}
	}
	if c.GuacdAddr != "" {
		if err := validateHostPort("SLIPRAIL_GUACD_ADDR", c.GuacdAddr); err != nil {
			return err
		}
	}
	if err := validateHTTPURL("SLIPRAIL_BASE_URL", c.BaseURL); err != nil {
		return err
	}
	if c.AuthMode == AuthModeOIDC || c.AuthMode == AuthModeHybrid {
		if c.OIDC.Issuer == "" || c.OIDC.ClientID == "" || c.OIDC.RedirectURL == "" {
			return errors.New("SLIPRAIL_OIDC_ISSUER, SLIPRAIL_OIDC_CLIENT_ID, and SLIPRAIL_OIDC_REDIRECT_URL are required when auth mode includes oidc")
		}
		if err := validateHTTPURL("SLIPRAIL_OIDC_ISSUER", c.OIDC.Issuer); err != nil {
			return err
		}
		if err := validateHTTPURL("SLIPRAIL_OIDC_REDIRECT_URL", c.OIDC.RedirectURL); err != nil {
			return err
		}
	}
	if c.Azure.KeyringVaultURL != "" {
		if err := validateHTTPURL("SLIPRAIL_KEYRING_VAULT_URL", c.Azure.KeyringVaultURL); err != nil {
			return err
		}
	}
	if c.Azure.TokenEndpoint != "" {
		if err := validateHTTPURL("SLIPRAIL_AZURE_TOKEN_ENDPOINT", c.Azure.TokenEndpoint); err != nil {
			return err
		}
	}
	if c.DemoSSHPort < 1 || c.DemoSSHPort > 65535 {
		return fmt.Errorf("invalid SLIPRAIL_DEMO_SSH_PORT: %d", c.DemoSSHPort)
	}
	if c.AuditSinkRequired && strings.TrimSpace(c.AuditSinkURL) == "" {
		return errors.New("SLIPRAIL_AUDIT_SINK_URL is required when SLIPRAIL_AUDIT_SINK_REQUIRED=true")
	}
	if c.AuditSinkURL != "" {
		if err := validateHTTPURL("SLIPRAIL_AUDIT_SINK_URL", c.AuditSinkURL); err != nil {
			return err
		}
	}
	switch c.AuditSinkFormat {
	case "", "jsonl", "cef":
	default:
		return fmt.Errorf("invalid SLIPRAIL_AUDIT_SINK_FORMAT %q (expected jsonl or cef)", c.AuditSinkFormat)
	}
	if c.WebhookURL != "" {
		if err := validateHTTPURL("SLIPRAIL_WEBHOOK_URL", c.WebhookURL); err != nil {
			return err
		}
	}
	switch c.WebhookFormat {
	case "", "json", "slack", "teams":
	default:
		return fmt.Errorf("invalid SLIPRAIL_WEBHOOK_FORMAT %q (expected json, slack, or teams)", c.WebhookFormat)
	}
	if err := c.validateSMTP(); err != nil {
		return err
	}
	for _, entry := range c.TrustedProxyCIDRs {
		raw := strings.TrimSpace(entry)
		if raw == "" {
			continue
		}
		if _, err := netip.ParsePrefix(raw); err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return fmt.Errorf("invalid SLIPRAIL_TRUSTED_PROXY_CIDRS entry %q: expected CIDR prefix or IP address", raw)
			}
			if addr.Zone() != "" {
				return fmt.Errorf("invalid SLIPRAIL_TRUSTED_PROXY_CIDRS entry %q: IPv6 zone identifiers are not permitted", raw)
			}
		}
	}
	return nil
}

func validateHTTPURL(envName, raw string) error {
	trimmed := strings.TrimSpace(raw)
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("invalid %s: URL must not contain whitespace or control characters", envName)
		}
	}
	u, err := url.Parse(trimmed)
	scheme := ""
	if u != nil {
		scheme = strings.ToLower(u.Scheme)
	}
	if err != nil || (scheme != "http" && scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("invalid %s: expected http:// or https:// URL with host", envName)
	}
	return nil
}

func validateHostPort(envName, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("invalid %s: expected host:port address", envName)
	}
	_, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid %s %q: expected host:port address (%w)", envName, raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid %s port %q: must be between 0 and 65535", envName, portStr)
	}
	return nil
}

// EnsureVaultKey ensures a 32-byte AES-256 vault master key is available.
// If SLIPRAIL_VAULT_KEY was not provided, it loads or creates a 0600 key file next to DBPath
// when running in local/demo mode, or returns an error if DBPath is in-memory and unconfigured.
func (c *Config) EnsureVaultKey() ([]byte, error) {
	if len(c.VaultKey) == 32 {
		return c.VaultKey, nil
	}
	if c.DBPath == ":memory:" || strings.HasPrefix(c.DBPath, "file::memory:") {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate ephemeral vault key: %w", err)
		}
		c.VaultKey = key
		return key, nil
	}

	dir := filepath.Dir(c.DBPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory for vault key: %w", err)
	}
	keyPath := filepath.Join(dir, "vault.key")
	if fi, lstatErr := os.Lstat(keyPath); lstatErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refused vault key path %s: must be a regular file (not a symlink)", keyPath)
		}
		f, openErr := os.Open(keyPath)
		if openErr != nil {
			return nil, fmt.Errorf("open vault key file: %w", openErr)
		}
		ffi, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat opened vault key file: %w", statErr)
		}
		if !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
			_ = f.Close()
			return nil, fmt.Errorf("refused vault key path %s: file changed or became a symlink during open", keyPath)
		}
		if ffi.Mode().Perm()&0o077 != 0 {
			_ = f.Chmod(0o600)
		}
		const maxVaultKeyFileBytes = 4096
		data, err := io.ReadAll(io.LimitReader(f, maxVaultKeyFileBytes+1))
		_ = f.Close()
		defer func() {
			for i := range data {
				data[i] = 0
			}
		}()
		if err != nil {
			return nil, fmt.Errorf("read vault key file: %w", err)
		}
		if len(data) > maxVaultKeyFileBytes {
			return nil, fmt.Errorf("vault key file %s exceeds %d-byte security limit", keyPath, maxVaultKeyFileBytes)
		}
		decoded, decErr := decodeKey32Bytes(bytes.TrimSpace(data))
		if decErr != nil {
			return nil, fmt.Errorf("invalid stored vault key at %s: %w", keyPath, decErr)
		}
		c.VaultKey, c.VaultKeyFile = decoded, keyPath
		return decoded, nil
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat vault key file: %w", lstatErr)
	}

	if !c.DemoMode && c.AuthMode == AuthModeOIDC {
		return nil, errors.New("SLIPRAIL_VAULT_KEY must be explicitly configured in production OIDC mode")
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(key))+1)
	base64.StdEncoding.Encode(encoded, key)
	encoded[len(encoded)-1] = '\n'
	defer func() {
		for i := range encoded {
			encoded[i] = 0
		}
	}()
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create vault key file: %w", err)
	}
	if _, wErr := f.Write(encoded); wErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write vault key file: %w", wErr)
	}
	_ = f.Chmod(0o600)
	if sErr := f.Sync(); sErr != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("sync vault key file: %w", sErr)
	}
	if cErr := f.Close(); cErr != nil {
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("close vault key file: %w", cErr)
	}
	c.VaultKey, c.VaultKeyFile = key, keyPath
	return key, nil
}

func decodeKey32(raw string) ([]byte, error) {
	buf := []byte(raw)
	defer func() {
		for i := range buf {
			buf[i] = 0
		}
	}()
	return decodeKey32Bytes(buf)
}

func decodeKey32Bytes(raw []byte) ([]byte, error) {
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(raw))+3)
	n, err := base64.StdEncoding.Decode(decoded, raw)
	if err != nil {
		n, err = base64.RawStdEncoding.Decode(decoded, raw)
		if err != nil {
			for i := range decoded {
				decoded[i] = 0
			}
			return nil, errors.New("must be base64 encoded")
		}
	}
	if n != 32 {
		for i := range decoded {
			decoded[i] = 0
		}
		return nil, fmt.Errorf("expected 32 bytes (256 bits), got %d bytes", n)
	}
	out := make([]byte, 32)
	copy(out, decoded[:32])
	for i := range decoded {
		decoded[i] = 0
	}
	return out, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c *Config) validateSMTP() error {
	if c.SMTPAddr == "" {
		return nil
	}
	if _, port, err := net.SplitHostPort(c.SMTPAddr); err != nil || port == "" {
		return fmt.Errorf("SLIPRAIL_SMTP_ADDR must be a host and port, such as mail.example.com.au:587")
	}
	if from, err := mail.ParseAddress(c.SMTPFrom); err != nil || from.Address != c.SMTPFrom {
		return errors.New("SLIPRAIL_SMTP_FROM must be an email address, such as sliprail@example.com.au")
	}
	if (c.SMTPUsername == "") != (c.SMTPPassword == "") {
		return errors.New("set both SLIPRAIL_SMTP_USERNAME and SLIPRAIL_SMTP_PASSWORD, or neither")
	}
	switch c.SMTPSecurity {
	case "", "starttls", "tls":
	case "off":
		if c.SMTPUsername != "" {
			return errors.New("SLIPRAIL_SMTP_SECURITY=off would send the password unprotected; use starttls or tls")
		}
	default:
		return fmt.Errorf("invalid SLIPRAIL_SMTP_SECURITY %q (expected starttls, tls, or off)", c.SMTPSecurity)
	}
	return nil
}

// ProviderName names the identity provider on the sign-in button, if it is Microsoft.
func (c OIDCConfig) ProviderName() string {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Hostname()) {
	case "login.microsoftonline.com", "login.microsoftonline.us", "login.partner.microsoftonline.cn", "sts.windows.net":
		return "Microsoft"
	}
	return ""
}
