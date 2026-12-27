package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestProductionDeployTemplatesAndAlertMetricCoverage(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// 1. Extract all real Prometheus metric names emitted by internal/api/metrics.go.
	metricsSrc, err := os.ReadFile(filepath.Join(root, "internal", "api", "metrics.go"))
	if err != nil {
		t.Fatalf("read metrics.go: %v", err)
	}
	metricDefRe := regexp.MustCompile(`# TYPE (sliprail_[a-z0-9_]+) `)
	emittedMetrics := make(map[string]bool)
	for _, m := range metricDefRe.FindAllStringSubmatch(string(metricsSrc), -1) {
		emittedMetrics[m[1]] = true
	}
	if len(emittedMetrics) < 15 {
		t.Fatalf("expected >=15 emitted sliprail_* metrics in metrics.go, found %d", len(emittedMetrics))
	}

	// 2. Verify deploy/prometheus/alerts.yml only references real emitted sliprail_* metrics.
	alertsRaw, err := os.ReadFile(filepath.Join(root, "deploy", "prometheus", "alerts.yml"))
	if err != nil {
		t.Fatalf("read deploy/prometheus/alerts.yml: %v", err)
	}
	alertsText := string(alertsRaw)
	metricUseRe := regexp.MustCompile(`\b(sliprail_[a-z0-9_]+)\b`)
	used := metricUseRe.FindAllStringSubmatch(alertsText, -1)
	if len(used) < 8 {
		t.Fatalf("expected >=8 sliprail_* metric references in alerts.yml, found %d", len(used))
	}
	for _, m := range used {
		name := m[1]
		if !emittedMetrics[name] {
			t.Errorf("deploy/prometheus/alerts.yml references unknown Prometheus metric %q (not emitted by internal/api/metrics.go)", name)
		}
	}
	for _, requiredAlert := range []string{
		"SliprailAuditChainBroken",
		"SliprailEmergencyFreezeActive",
		"SliprailBreakGlassUnreviewed",
		"SliprailSIEMSinkDegraded",
		"SliprailPendingApprovalSLABreach",
		"SliprailStaleVaultCredentials",
		"SliprailHighFlaggedCommandRate",
		"SliprailSQLiteIntegrityFailed",
	} {
		if !strings.Contains(alertsText, "alert: "+requiredAlert) {
			t.Errorf("deploy/prometheus/alerts.yml missing expected alert rule %s", requiredAlert)
		}
	}

	// 3. Verify systemd unit hardening directives.
	svcRaw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", "sliprail.service"))
	if err != nil {
		t.Fatalf("read deploy/systemd/sliprail.service: %v", err)
	}
	svcText := string(svcRaw)
	for _, directive := range []string{
		"ExecStart=/usr/local/bin/sliprail serve",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"PrivateTmp=true",
		"UMask=0077",
		"ReadWritePaths=/var/lib/sliprail",
		"ProtectClock=true",
		"ProtectKernelLogs=true",
		"RestrictNamespaces=true",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"SystemCallArchitectures=native",
	} {
		if !strings.Contains(svcText, directive) {
			t.Errorf("deploy/systemd/sliprail.service missing hardening directive %q", directive)
		}
	}

	// 4. Verify production .env.example safe defaults.
	envRaw, err := os.ReadFile(filepath.Join(root, "deploy", "systemd", "sliprail.env.example"))
	if err != nil {
		t.Fatalf("read deploy/systemd/sliprail.env.example: %v", err)
	}
	envText := string(envRaw)
	for _, setting := range []string{
		"SLIPRAIL_AUTH_MODE=oidc",
		"SLIPRAIL_DEMO_MODE=false",
		"SLIPRAIL_ALLOW_SELF_APPROVAL=false",
		"SLIPRAIL_COOKIE_SECURE=true",
		"SLIPRAIL_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128",
		"SLIPRAIL_SSH_STRICT_HOST_KEY=true",
		"SLIPRAIL_SSH_IDLE_TIMEOUT=15m",
	} {
		if !strings.Contains(envText, setting) {
			t.Errorf("deploy/systemd/sliprail.env.example missing production default %q", setting)
		}
	}

	// 5. Verify Nginx and Caddy WebSocket reverse-proxy templates.
	nginxRaw, err := os.ReadFile(filepath.Join(root, "deploy", "nginx", "sliprail.conf"))
	if err != nil {
		t.Fatalf("read deploy/nginx/sliprail.conf: %v", err)
	}
	nginxText := string(nginxRaw)
	for _, needle := range []string{
		"proxy_http_version 1.1;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $connection_upgrade;",
		`proxy_set_header Connection "";`,
		"ssl_session_tickets off;",
		"proxy_buffering off;",
		"location = /metrics",
		"location = /api/v1/rdp/internal/redeem",
	} {
		if !strings.Contains(nginxText, needle) {
			t.Errorf("deploy/nginx/sliprail.conf missing %q", needle)
		}
	}

	if nPass, nReal := strings.Count(nginxText, "proxy_pass http://sliprail_backend;"), strings.Count(nginxText, "proxy_set_header X-Real-IP $remote_addr;"); nPass == 0 || nPass != nReal {
		t.Errorf("deploy/nginx/sliprail.conf must set X-Real-IP $remote_addr on every proxy_pass block (proxy_pass=%d, X-Real-IP=%d)", nPass, nReal)
	}

	caddyRaw, err := os.ReadFile(filepath.Join(root, "deploy", "caddy", "Caddyfile"))
	if err != nil {
		t.Fatalf("read deploy/caddy/Caddyfile: %v", err)
	}
	caddyText := string(caddyRaw)
	for _, needle := range []string{
		"reverse_proxy 127.0.0.1:8080",
		"header_up X-Real-IP {remote_host}",
		"flush_interval -1",
		"Strict-Transport-Security",
		"/api/v1/rdp/internal/redeem",
	} {
		if !strings.Contains(caddyText, needle) {
			t.Errorf("deploy/caddy/Caddyfile missing %q", needle)
		}
	}
	if nRP, nReal := strings.Count(caddyText, "reverse_proxy 127.0.0.1:8080"), strings.Count(caddyText, "header_up X-Real-IP {remote_host}"); nRP == 0 || nRP != nReal {
		t.Errorf("deploy/caddy/Caddyfile must overwrite X-Real-IP on every reverse_proxy block to prevent client IP spoofing (reverse_proxy=%d, X-Real-IP=%d)", nRP, nReal)
	}

	// The server needs up to 39 seconds to stop: 5 for sessions, 10 for requests, and 8 each for emails, alerts, and the SIEM.
	for path, want := range map[string]string{"docker-compose.yml": "stop_grace_period: 45s", "deploy/systemd/sliprail.service": "TimeoutStopSec=45s"} {
		if raw, err := os.ReadFile(filepath.Join(root, path)); err != nil || !strings.Contains(string(raw), want) {
			t.Errorf("%s must have %q, or the server is killed before it has logged the alerts that it could not send (%v)", path, want, err)
		}
	}

	// 6. Verify Sentinel KQL detection pack includes latest sovereign PAM rules.
	kqlRaw, err := os.ReadFile(filepath.Join(root, "deploy", "sentinel", "SliprailAudit_CL.kql"))
	if err != nil {
		t.Fatalf("read deploy/sentinel/SliprailAudit_CL.kql: %v", err)
	}
	kqlText := string(kqlRaw)
	for _, needle := range []string{
		"session.rdp_clipboard_blocked",
		"session.commands_exported",
		"ssh_ca.cert_revoked",
		"session.host_key_unpinned_refused",
		"auth.account_locked",
		"session.recording_path_rejected",
		"recordings.prune_path_rejected",
		"user.offboard_access_revoked",
		"auth.mfa_disabled",
		"auth.oidc_subject_mismatch",
		"auth.oidc_email_unverified",
		"rdp.ticket_redeem_denied",
		"rdp.ticket_redeem_failed",
		"credential.delete_refused",
		"cli.ticket_verify_denied",
	} {
		if !strings.Contains(kqlText, needle) {
			t.Errorf("deploy/sentinel/SliprailAudit_CL.kql missing detection rule for %q", needle)
		}
	}

	// 7. Verify Docker Compose container runtime hardening directives (read-only rootfs, cap_drop ALL, no-new-privileges).
	composeRaw, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	composeText := string(composeRaw)
	for _, needle := range []string{
		"read_only: true",
		"no-new-privileges:true",
		"- ALL",
		"/tmp:rw,noexec,nosuid",
	} {
		if !strings.Contains(composeText, needle) {
			t.Errorf("docker-compose.yml missing container hardening directive %q", needle)
		}
	}

	// 8. Enforce zero em dashes across all deploy/ templates.
	for _, rel := range []string{
		"deploy/systemd/sliprail.service",
		"deploy/systemd/sliprail.env.example",
		"deploy/caddy/Caddyfile",
		"deploy/nginx/sliprail.conf",
		"deploy/prometheus/alerts.yml",
	} {
		raw, rErr := os.ReadFile(filepath.Join(root, rel))
		if rErr != nil {
			t.Fatalf("read %s: %v", rel, rErr)
		}
		if strings.Contains(string(raw), "\u2014") {
			t.Errorf("%s contains a forbidden em dash", rel)
		}
	}
}

// TestEverySettingIsDocumentedAndReachesCompose guards against settings that an operator
// configures in .env but Docker Compose never passes to the server.
func TestEverySettingIsDocumentedAndReachesCompose(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatalf("read %v: %v", parts, err)
		}
		return string(raw)
	}

	documented := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^(SLIPRAIL_\w+)=`).FindAllStringSubmatch(read(".env.example"), -1) {
		documented[m[1]] = true
	}
	settings := regexp.MustCompile(`"(SLIPRAIL_\w+)"`).FindAllStringSubmatch(read("internal", "config", "config.go"), -1)
	if len(settings) < 40 {
		t.Fatalf("expected to find the server settings in config.go, found %d", len(settings))
	}
	for _, m := range settings {
		if !documented[m[1]] {
			t.Errorf("%s is read by the server but missing from .env.example", m[1])
		}
	}

	server, _, found := strings.Cut(read("docker-compose.yml"), "\n  demo-ssh-target:")
	if !found || !regexp.MustCompile(`env_file:\s+- path: \.env\s+required: false`).MatchString(server) {
		t.Errorf("docker-compose.yml must load .env into the sliprail service, or most settings are silently ignored")
	}
	if !strings.Contains(server, "${SLIPRAIL_HTTP_PUBLISH:-8080}:8080") || !strings.Contains(server, "required: false\n    networks") {
		t.Errorf("in production, Compose must be able to publish to the reverse proxy alone and to leave out the practice SSH server")
	}
	if !strings.Contains(read("docker-compose.yml"), "profiles: [demo]") || !strings.Contains(read(".env.example"), "\nCOMPOSE_PROFILES=demo\n") {
		t.Errorf("the practice SSH server must start only in the demo profile, which .env.example turns on")
	}
}
