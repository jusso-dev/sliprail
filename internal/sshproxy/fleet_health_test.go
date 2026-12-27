package sshproxy_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestFleetSSHHealthCheckDetectsHostKeyDriftUnreachableAndSkipsMaintenance(t *testing.T) {
	ctx := context.Background()

	sshdOK, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-fleet-ok",
		AllowedUser:     "opsadmin",
		AllowedPassword: "fleet-secret-password",
	})
	if err != nil {
		t.Fatalf("start sshdOK: %v", err)
	}
	defer sshdOK.Close()

	sshdDrift, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-fleet-drift",
		AllowedUser:     "opsadmin",
		AllowedPassword: "fleet-secret-password",
	})
	if err != nil {
		t.Fatalf("start sshdDrift: %v", err)
	}
	defer sshdDrift.Close()

	// Find a closed port on localhost for deterministic TCP refusal.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp: %v", err)
	}
	_, closedPortStr, _ := net.SplitHostPort(closedLn.Addr().String())
	closedPort, _ := strconv.Atoi(closedPortStr)
	_ = closedLn.Close()

	okHost, okPortStr, _ := net.SplitHostPort(sshdOK.Addr())
	okPort, _ := strconv.Atoi(okPortStr)
	drHost, drPortStr, _ := net.SplitHostPort(sshdDrift.Addr())
	drPort, _ := strconv.Atoi(drPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "fleet.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	audCk := demoSignIn(t, srv.URL, "dave.auditor@acme.demo")

	// 1. RBAC: operator and auditor cannot run fleet health checks (403).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/health-check", opCk, nil, http.StatusForbidden, nil)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/health-check", audCk, nil, http.StatusForbidden, nil)

	var credResp struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{
		"name":     "fleet-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "fleet-secret-password",
	}, http.StatusCreated, &credResp)

	// Target 1: Healthy SSH host with matching pinned host key.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-fleet-ok",
		"protocol":             "ssh",
		"hostname":             okHost,
		"port":                 okPort,
		"credential_id":        credResp.Credential.ID,
		"host_key_fingerprint": sshdOK.HostKeyFingerprint(),
	}, http.StatusCreated, nil)

	// Target 2: SSH host with intentionally mismatched pinned host key (host-key drift / MITM alert!).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-fleet-drift",
		"protocol":             "ssh",
		"hostname":             drHost,
		"port":                 drPort,
		"credential_id":        credResp.Credential.ID,
		"host_key_fingerprint": "SHA256:0000000000000000000000000000000000000000000",
	}, http.StatusCreated, nil)

	// Target 3: Unreachable SSH host.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":          "syd-fleet-down",
		"protocol":      "ssh",
		"hostname":      "127.0.0.1",
		"port":          closedPort,
		"credential_id": credResp.Credential.ID,
	}, http.StatusCreated, nil)

	// Target 4: Disabled maintenance-mode SSH host (must be skipped!).
	disabled := false
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":          "syd-fleet-paused",
		"protocol":      "ssh",
		"hostname":      "127.0.0.1",
		"port":          closedPort,
		"credential_id": credResp.Credential.ID,
		"enabled":       disabled,
	}, http.StatusCreated, nil)

	// 2. Run fleet health check as admin.
	var fleetOut struct {
		Report sshproxy.FleetHealthReport `json:"report"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/health-check", adminCk, nil, http.StatusOK, &fleetOut)

	rep := fleetOut.Report
	if rep.Checked != 3 || rep.Passed != 1 || rep.Failed != 2 || rep.HostKeyDrift != 1 || rep.SkippedDisabled != 1 {
		t.Fatalf("unexpected fleet health report: %+v", rep)
	}
	for _, r := range rep.Results {
		if strings.Contains(r.Summary, "fleet-secret-password") || strings.Contains(r.Error, "fleet-secret-password") {
			t.Fatalf("fleet health check leaked secret password: %+v", r)
		}
		if r.TargetName == "syd-fleet-paused" {
			t.Fatalf("disabled maintenance target should not have been probed")
		}
	}

	// Verify high-severity audit event due to host-key drift.
	evs, err := auditLog.Query(ctx, audit.QueryFilter{Action: "targets.health_checked", Severity: "high"}, false)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 high-severity targets.health_checked audit event, got len=%d err=%v", len(evs), err)
	}

	// 3. Desktops are checked too, and what does not fit in one run is counted, not left out without a word.
	var rdpCred struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{"name": "desk", "provider": "local", "kind": "rdp_password", "username": "ops", "password": "x-1"}, http.StatusCreated, &rdpCred)
	for i := range 300 {
		httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{"name": fmt.Sprintf("desk-%03d", i), "protocol": "rdp", "hostname": "127.0.0.1", "port": closedPort,
			"credential_id": rdpCred.Credential.ID}, http.StatusCreated, nil)
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/health-check", adminCk, nil, http.StatusOK, &fleetOut)
	if rep := fleetOut.Report; rep.Checked != 300 || rep.NotChecked != 3 || rep.Failed < 298 {
		t.Fatalf("checked %d, failed %d, not checked %d", rep.Checked, rep.Failed, rep.NotChecked)
	}
}
