package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsAndValidation(t *testing.T) {
	cfg, err := Load(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("unexpected error loading defaults: %v", err)
	}
	if cfg.AuthMode != AuthModeLocal {
		t.Fatalf("expected default auth mode local, got %s", cfg.AuthMode)
	}
	if cfg.AllowSelfApproval {
		t.Fatalf("expected self approval to default to false")
	}
	if cfg.TrustProxy {
		t.Fatalf("expected trust proxy to default to false")
	}
	if cfg.DataResidency == "" {
		t.Fatalf("expected default Australian data residency")
	}

	cfgProxy, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TRUST_PROXY":         "true",
		"SLIPRAIL_TRUSTED_PROXY_CIDRS": "127.0.0.1/32, ::1/128, 10.20.0.5",
	}))
	if err != nil {
		t.Fatalf("unexpected error loading trust proxy true: %v", err)
	}
	if !cfgProxy.TrustProxy || len(cfgProxy.TrustedProxyCIDRs) != 3 {
		t.Fatalf("expected TrustProxy=true and 3 TrustedProxyCIDRs, got %+v", cfgProxy.TrustedProxyCIDRs)
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TRUSTED_PROXY_CIDRS": "127.0.0.1/32,not-a-cidr",
	})); err == nil {
		t.Fatalf("expected invalid SLIPRAIL_TRUSTED_PROXY_CIDRS to fail config.Load")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TRUSTED_PROXY_CIDRS": " , , ",
	})); err == nil {
		t.Fatalf("expected separator-only SLIPRAIL_TRUSTED_PROXY_CIDRS to fail closed")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TRUSTED_PROXY_CIDRS": "fe80::1%eth0",
	})); err == nil {
		t.Fatalf("expected IPv6 zone-qualified SLIPRAIL_TRUSTED_PROXY_CIDRS to fail config.Load")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TRUST_PROXY": "notabool",
	})); err == nil {
		t.Fatalf("expected invalid SLIPRAIL_TRUST_PROXY to fail config.Load")
	}

	// OIDC mode without issuer/client_id must fail validation.
	_, err = Load(mapLookup(map[string]string{
		"SLIPRAIL_AUTH_MODE": "oidc",
	}))
	if err == nil {
		t.Fatalf("expected error when oidc mode lacks issuer/client_id")
	}

	// Valid OIDC mode with 32-byte key.
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	cfg, err = Load(mapLookup(map[string]string{
		"SLIPRAIL_AUTH_MODE":       "oidc",
		"SLIPRAIL_OIDC_ISSUER":     "https://login.microsoftonline.com/tenant/v2.0",
		"SLIPRAIL_OIDC_CLIENT_ID":  "client-123",
		"SLIPRAIL_VAULT_KEY":       base64.StdEncoding.EncodeToString(rawKey),
		"SLIPRAIL_REAPER_INTERVAL": "2s",
	}))
	if err != nil {
		t.Fatalf("unexpected error loading valid oidc config: %v", err)
	}
	if len(cfg.VaultKey) != 32 {
		t.Fatalf("expected 32-byte vault key, got %d", len(cfg.VaultKey))
	}

	// Valid ITSM ticket pattern compiles cleanly; invalid regex fails fast.
	cfgWithTicket, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TICKET_PATTERN": `^(CHG|INC|REQ)-[0-9]{4}-[0-9]{4}$`,
	}))
	if err != nil {
		t.Fatalf("unexpected error loading valid ticket pattern: %v", err)
	}
	if cfgWithTicket.TicketPattern != `^(CHG|INC|REQ)-[0-9]{4}-[0-9]{4}$` {
		t.Fatalf("unexpected ticket pattern: %q", cfgWithTicket.TicketPattern)
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_TICKET_PATTERN": `[unclosed`,
	})); err == nil {
		t.Fatalf("expected invalid SLIPRAIL_TICKET_PATTERN regex to fail config.Load")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_AUDIT_SINK_URL": `file:///etc/passwd`,
	})); err == nil {
		t.Fatalf("expected non-HTTP SLIPRAIL_AUDIT_SINK_URL to fail config.Load")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_WEBHOOK_URL": `ftp://hooks.example.au/alert`,
	})); err == nil {
		t.Fatalf("expected non-HTTP SLIPRAIL_WEBHOOK_URL to fail config.Load")
	}
	for name, env := range map[string]map[string]string{
		"bad_base_url":    {"SLIPRAIL_BASE_URL": "javascript:alert(1)"},
		"crlf_base_url":   {"SLIPRAIL_BASE_URL": "https://pam.acme.au\r\nX-Inject: 1"},
		"bad_listen_addr": {"SLIPRAIL_LISTEN_ADDR": "8080"},
		"bad_ssh_listen":  {"SLIPRAIL_SSH_LISTEN_ADDR": "localhost:99999"},
		"bad_guacd_addr":  {"SLIPRAIL_GUACD_ADDR": "guacd-no-port"},
		"bad_azure_token": {"SLIPRAIL_AZURE_TOKEN_ENDPOINT": "file:///etc/passwd"},
		"sink_req_no_url": {"SLIPRAIL_AUDIT_SINK_REQUIRED": "true"},
		"bad_sink_format": {"SLIPRAIL_AUDIT_SINK_FORMAT": "xml"},
		"bad_wh_format":   {"SLIPRAIL_WEBHOOK_FORMAT": "pagerduty"},
		"bad_kv_url":      {"SLIPRAIL_KEYRING_VAULT_URL": "file:///etc/passwd"},
		"bad_oidc_issuer": {
			"SLIPRAIL_AUTH_MODE":      "oidc",
			"SLIPRAIL_OIDC_ISSUER":    "ftp://login.example.au",
			"SLIPRAIL_OIDC_CLIENT_ID": "cid",
		},
	} {
		if _, err := Load(mapLookup(env)); err == nil {
			t.Fatalf("expected %s to fail config.Load", name)
		}
	}
}

func TestEnsureVaultKeyPersistsAndReloads(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sliprail.db")

	cfg1, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_DB_PATH":   dbPath,
		"SLIPRAIL_DEMO_MODE": "true",
	}))
	if err != nil {
		t.Fatalf("load cfg1: %v", err)
	}
	key1, err := cfg1.EnsureVaultKey()
	if err != nil {
		t.Fatalf("ensure key1: %v", err)
	}

	cfg2, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_DB_PATH":   dbPath,
		"SLIPRAIL_DEMO_MODE": "true",
	}))
	if err != nil {
		t.Fatalf("load cfg2: %v", err)
	}
	key2, err := cfg2.EnsureVaultKey()
	if err != nil {
		t.Fatalf("ensure key2: %v", err)
	}
	if string(key1) != string(key2) {
		t.Fatalf("expected reloaded vault key to match persisted key")
	}
	fi, err := os.Stat(filepath.Join(dir, "vault.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected vault.key permissions 0600, got err=%v mode=%o", err, fi.Mode().Perm())
	}

	// Symlink at vault.key must be refused!
	symDir := t.TempDir()
	outsideKey := filepath.Join(t.TempDir(), "outside.key")
	_ = os.WriteFile(outsideKey, []byte(base64.StdEncoding.EncodeToString(key1)+"\n"), 0o600)
	if err := os.Symlink(outsideKey, filepath.Join(symDir, "vault.key")); err != nil {
		t.Fatalf("symlink vault.key: %v", err)
	}
	cfgSym, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_DB_PATH":   filepath.Join(symDir, "sliprail.db"),
		"SLIPRAIL_DEMO_MODE": "true",
	}))
	if err != nil {
		t.Fatalf("load cfgSym: %v", err)
	}
	if _, err := cfgSym.EnsureVaultKey(); err == nil {
		t.Fatalf("expected EnsureVaultKey to refuse symlink vault.key")
	}

	// Overly permissive existing vault.key (0644) must be tightened to 0600 on reload.
	if err := os.Chmod(filepath.Join(dir, "vault.key"), 0o644); err != nil {
		t.Fatalf("chmod vault.key 0644: %v", err)
	}
	cfgTighten, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_DB_PATH":        dbPath,
		"SLIPRAIL_DEMO_MODE":      "true",
		"SLIPRAIL_AUDIT_HMAC_KEY": base64.RawStdEncoding.EncodeToString(key1),
	}))
	if err != nil || len(cfgTighten.AuditHMACKey) != 32 {
		t.Fatalf("expected unpadded base64 SLIPRAIL_AUDIT_HMAC_KEY accepted, err=%v len=%d", err, len(cfgTighten.AuditHMACKey))
	}
	if _, err := cfgTighten.EnsureVaultKey(); err != nil {
		t.Fatalf("EnsureVaultKey tighten: %v", err)
	}
	if fi2, err := os.Stat(filepath.Join(dir, "vault.key")); err != nil || fi2.Mode().Perm() != 0o600 {
		t.Fatalf("expected vault.key tightened to 0600, err=%v mode=%o", err, fi2.Mode().Perm())
	}
	if _, err := Load(mapLookup(map[string]string{"SLIPRAIL_BASE_URL": "https://pam.acme.au/\x1b[31m"})); err == nil {
		t.Fatalf("expected ESC control char in SLIPRAIL_BASE_URL rejected")
	}

	// Oversized vault.key (>4 KiB) must be rejected cleanly.
	bigDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(bigDir, "vault.key"), bytes.Repeat([]byte("A"), 5000), 0o600); err != nil {
		t.Fatalf("write oversized vault.key: %v", err)
	}
	cfgBig, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_DB_PATH":   filepath.Join(bigDir, "sliprail.db"),
		"SLIPRAIL_DEMO_MODE": "true",
	}))
	if err != nil {
		t.Fatalf("load cfgBig: %v", err)
	}
	if _, err := cfgBig.EnsureVaultKey(); err == nil {
		t.Fatalf("expected oversized vault.key file rejected")
	}

	// Malformed URL error must NEVER echo secret query strings or userinfo back into startup logs.
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_WEBHOOK_URL": "ftp://user:pass@hooks.example.au/notify?sig=SUPER_SECRET_SIG",
	})); err == nil {
		t.Fatalf("expected non-HTTP webhook URL rejected")
	} else if strings.Contains(err.Error(), "SUPER_SECRET_SIG") || strings.Contains(err.Error(), "pass") {
		t.Fatalf("config validation error leaked raw webhook secret URL: %v", err)
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_BASE_URL": "https://:8080",
	})); err == nil {
		t.Fatalf("expected hostless URL https://:8080 rejected")
	}
	if _, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_SSH_PUBLIC_HOST": "bastion.au; rm -rf /",
	})); err == nil {
		t.Fatalf("expected shell metacharacters in SLIPRAIL_SSH_PUBLIC_HOST rejected")
	}
	if cfgOK, err := Load(mapLookup(map[string]string{
		"SLIPRAIL_SSH_PUBLIC_HOST": "pam.syd.example.com.au",
	})); err != nil || cfgOK.SSHPublicHost != "pam.syd.example.com.au" {
		t.Fatalf("expected clean SLIPRAIL_SSH_PUBLIC_HOST accepted, got err=%v", err)
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestAccessPolicyLimits(t *testing.T) {
	load := func(env map[string]string) (*Config, error) {
		return Load(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	}
	cfg, err := load(nil)
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}
	if cfg.AccessInactivityDays != 45 || cfg.AccessRevalidationDays != 365 {
		t.Fatalf("expected ISM-1648 and ISM-1647 defaults, got %d and %d", cfg.AccessInactivityDays, cfg.AccessRevalidationDays)
	}
	cfg, err = load(map[string]string{"SLIPRAIL_ACCESS_INACTIVITY_DAYS": "0", "SLIPRAIL_ACCESS_REVALIDATION_DAYS": "180"})
	if err != nil || cfg.AccessInactivityDays != 0 || cfg.AccessRevalidationDays != 180 {
		t.Fatalf("expected explicit limits honoured, got %+v (err=%v)", cfg, err)
	}
	for _, key := range []string{"SLIPRAIL_ACCESS_INACTIVITY_DAYS", "SLIPRAIL_ACCESS_REVALIDATION_DAYS"} {
		for _, bad := range []string{"-1", "3651", "soon"} {
			if _, err := load(map[string]string{key: bad}); err == nil {
				t.Fatalf("expected %s=%s to be rejected", key, bad)
			}
		}
	}
}

func TestSMTPSettings(t *testing.T) {
	load := func(extra map[string]string) error {
		env := map[string]string{"SLIPRAIL_SMTP_ADDR": "mail.acme.au:587", "SLIPRAIL_SMTP_FROM": "sliprail@acme.au"}
		for k, v := range extra {
			env[k] = v
		}
		_, err := Load(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		return err
	}
	signIn := map[string]string{"SLIPRAIL_SMTP_USERNAME": "u", "SLIPRAIL_SMTP_PASSWORD": "hunter2"}
	for _, good := range []map[string]string{nil, signIn, {"SLIPRAIL_SMTP_SECURITY": "off"}, {"SLIPRAIL_SMTP_ADDR": ""}} {
		if err := load(good); err != nil {
			t.Errorf("%v: %v", good, err)
		}
	}
	for _, bad := range []map[string]string{
		{"SLIPRAIL_SMTP_ADDR": "mail.acme.au"}, {"SLIPRAIL_SMTP_FROM": ""}, {"SLIPRAIL_SMTP_FROM": "Sliprail <s@acme.au>"}, {"SLIPRAIL_SMTP_SECURITY": "ssl"},
		{"SLIPRAIL_SMTP_USERNAME": "u"}, {"SLIPRAIL_SMTP_USERNAME": "u", "SLIPRAIL_SMTP_PASSWORD": "hunter2", "SLIPRAIL_SMTP_SECURITY": "off"},
	} {
		if err := load(bad); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%v: expected a refusal without the password in it, got %v", bad, err)
		}
	}
}

func TestTimeZone(t *testing.T) {
	for raw, want := range map[string]string{"": "Australia/Sydney", "Australia/Perth": "Australia/Perth", "Sydney": "", "Local": "", "../etc/passwd": ""} {
		cfg, err := Load(func(k string) (string, bool) { return raw, k == "SLIPRAIL_TIME_ZONE" && raw != "" })
		if (err != nil) != (want == "") || err == nil && cfg.TimeZone.String() != want {
			t.Errorf("%q: got %v, err=%v", raw, cfg, err)
		}
	}
}

func TestConsoleIdleTimeout(t *testing.T) {
	load := func(v string) (*Config, error) {
		return Load(func(k string) (string, bool) { return v, k == "SLIPRAIL_CONSOLE_IDLE_TIMEOUT" && v != "" })
	}
	for raw, want := range map[string]time.Duration{"": 15 * time.Minute, "off": 0, "OFF": 0, "10m": 10 * time.Minute} {
		if cfg, err := load(raw); err != nil || cfg.ConsoleIdleTimeout != want {
			t.Errorf("%q: got %v (err=%v), want %v", raw, cfg, err, want)
		}
	}
	for _, bad := range []string{"0", "30s", "13h", "-5m", "soon"} {
		if _, err := load(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

// Someone copies the example for systemd and forgets one of the values.
func TestValuesFromTheExampleAreRefused(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/systemd/sliprail.env.example")
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		name, value, ok := strings.Cut(strings.TrimLeft(strings.TrimSpace(line), "# "), "=")
		if !ok || !strings.HasPrefix(name, "SLIPRAIL_") {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			settings[name] = value
		}
		if strings.Contains(value, "REPLACE_") && !slices.Contains(settingsToReplace, name) {
			t.Errorf("%s has to be replaced, but nothing checks that", name)
		}
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	settings["SLIPRAIL_VAULT_KEY"], settings["SLIPRAIL_AUDIT_HMAC_KEY"] = key, key
	if _, err := Load(mapLookup(settings)); err == nil || !strings.Contains(err.Error(), "SLIPRAIL_OIDC_ISSUER") {
		t.Errorf("got %v", err)
	}
	settings["SLIPRAIL_AUTH_MODE"] = "local" // then nothing uses the identity provider
	if _, err := Load(mapLookup(settings)); err != nil {
		t.Error(err)
	}
}
