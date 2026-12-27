package sshproxy_test

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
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

func TestAdminTargetConnectionHandshakeAndFailureModes(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-health-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "right-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "hc.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		OrgName:       "Acme IT AU",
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
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, br, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")

	var goodCred, badCred struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{
		"name":     "hc-good-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "right-password",
	}, http.StatusCreated, &goodCred)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{
		"name":     "hc-bad-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "wrong-password",
	}, http.StatusCreated, &badCred)

	var okTgt, badPinTgt, badAuthTgt struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-hc-ok",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        goodCred.Credential.ID,
		"host_key_fingerprint": sshd.HostKeyFingerprint(),
	}, http.StatusCreated, &okTgt)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-hc-bad-pin",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        goodCred.Credential.ID,
		"host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, http.StatusCreated, &badPinTgt)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":          "syd-hc-bad-auth",
		"protocol":      "ssh",
		"hostname":      sshHost,
		"port":          sshPort,
		"environment":   "staging",
		"eam_tier":      1,
		"credential_id": badCred.Credential.ID,
	}, http.StatusCreated, &badAuthTgt)

	// 1. Operator must be refused (403).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+okTgt.Target.ID+"/test-connection", opCk, nil, http.StatusForbidden, nil)

	// 2. Valid target passes TCP + host-key pin + server-side SSH auth!
	var outOK struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+okTgt.Target.ID+"/test-connection", adminCk, nil, http.StatusOK, &outOK)
	if !outOK.Result.OK || !outOK.Result.TCPReachable || outOK.Result.AuthVerified == nil || !*outOK.Result.AuthVerified || outOK.Result.HostKeyMatched == nil || !*outOK.Result.HostKeyMatched {
		t.Fatalf("expected healthy SSH connection test, got %+v", outOK.Result)
	}

	// 3. Mismatched pinned host key fails cleanly with host_key_matched=false!
	var outBadPin struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+badPinTgt.Target.ID+"/test-connection", adminCk, nil, http.StatusOK, &outBadPin)
	if outBadPin.Result.OK || !outBadPin.Result.TCPReachable || outBadPin.Result.HostKeyMatched == nil || *outBadPin.Result.HostKeyMatched {
		t.Fatalf("expected host key mismatch failure, got %+v", outBadPin.Result)
	}

	// 4. Wrong vaulted credential fails auth cleanly!
	var outBadAuth struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+badAuthTgt.Target.ID+"/test-connection", adminCk, nil, http.StatusOK, &outBadAuth)
	if outBadAuth.Result.OK || !outBadAuth.Result.TCPReachable || outBadAuth.Result.AuthVerified == nil || *outBadAuth.Result.AuthVerified {
		t.Fatalf("expected SSH auth failure, got %+v", outBadAuth.Result)
	}

	// 5. All 3 tests were recorded in the hash-chained audit ledger.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "target.connection_tested", Limit: 10}, false)
	if err != nil || len(events) != 3 {
		t.Fatalf("expected 3 target.connection_tested audit events, got %d (err=%v)", len(events), err)
	}
}
