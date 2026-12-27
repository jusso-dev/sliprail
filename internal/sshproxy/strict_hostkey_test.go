package sshproxy_test

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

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

func TestStrictSSHHostKeyPinningEnforcement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Verify config parsing for SLIPRAIL_SSH_STRICT_HOST_KEY.
	cfgParsed, err := config.Load(func(k string) (string, bool) {
		if k == "SLIPRAIL_SSH_STRICT_HOST_KEY" {
			return "true", true
		}
		return "", false
	})
	if err != nil || !cfgParsed.SSHStrictHostKey {
		t.Fatalf("expected SSHStrictHostKey=true from env, got cfg=%+v err=%v", cfgParsed, err)
	}

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-strict-hk",
		AllowedUser:     "opsadmin",
		AllowedPassword: "strict-hk-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "strict.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1",
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		MaxRecordingBytes: 1024 * 1024,
		SSHListenAddr:     "127.0.0.1:0",
		SSHStrictHostKey:  true,
		VaultKey:          key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)

	bastionLn, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer bastionLn.Close()

	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credResp struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "strict-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "strict-hk-password",
	}, http.StatusCreated, &credResp)

	// Register SSH target WITHOUT a pinned host_key_fingerprint.
	var tgtResp struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-strict-hk",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        credResp.Credential.ID,
		"max_duration_minutes": 15,
		"require_approval":     true,
		"approvals_required":   1,
	}, http.StatusCreated, &tgtResp)

	var reqResp struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtResp.Target.ID,
		"duration_minutes": 15,
		"ticket_ref":       "CHG-2026-HK01",
		"reason":           "Verify strict SSH host key pinning refusal",
	}, http.StatusCreated, &reqResp)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/approve", appCookie, map[string]string{
		"note": "Approved",
	}, http.StatusOK, &reqResp)

	// 1. WebSocket SSH must be refused with HTTP 403 while unpinned.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqResp.Request.ID
	_, wsResp, wsErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": {opCookie.String()}},
	})
	if wsErr == nil || wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on WebSocket SSH to unpinned target under strict mode, got err=%v resp=%v", wsErr, wsResp)
	}

	// 1b. A page cannot read that answer, so a browser gets the reason over the connection, but never a page of another site.
	fromBrowser := func(origin string) (string, error) {
		conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Cookie": {opCookie.String()}, "Origin": {origin}},
		})
		if err != nil {
			return "", err
		}
		defer conn.CloseNow()
		_, frame, err := conn.Read(ctx)
		return string(frame), err
	}
	if frame, err := fromBrowser(srv.URL); err != nil || !strings.Contains(frame, `"type":"error"`) || !strings.Contains(frame, "its host key is not saved") {
		t.Fatalf("the browser does not get the reason: %q, %v", frame, err)
	}
	if frame, err := fromBrowser("https://example.com"); err == nil {
		t.Fatalf("a page of another site got %q", frame)
	}

	// 2. Native SSH bastion ticket issuance must ALSO be refused with HTTP 403 while unpinned.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusForbidden, nil)

	// 2b. Live connection test must refuse to send vaulted credentials to an unpinned SSH host in strict mode!
	var unpinnedTest struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID+"/test-connection", adminCookie, nil, http.StatusOK, &unpinnedTest)
	if unpinnedTest.Result.OK || !unpinnedTest.Result.TCPReachable || unpinnedTest.Result.HostKeyMatched == nil || *unpinnedTest.Result.HostKeyMatched {
		t.Fatalf("expected strict-mode test-connection to refuse unpinned auth while reporting TCP reachable, got %+v", unpinnedTest.Result)
	}

	// Verify session.host_key_unpinned_refused events were logged to the audit chain.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.host_key_unpinned_refused"}, false)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected >=2 session.host_key_unpinned_refused audit events, got len=%d err=%v", len(events), err)
	}

	// 3. Probe the target's host key, verify case-flipped base64 digest is rejected, then pin exact digest!
	var probeOut struct {
		Probe sshproxy.HostKeyProbeResult `json:"probe"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID+"/probe-host-key", adminCookie, nil, http.StatusOK, &probeOut)
	if !strings.HasPrefix(probeOut.Probe.Fingerprint, "SHA256:") {
		t.Fatalf("expected SHA256 fingerprint from host-key probe, got %+v", probeOut.Probe)
	}

	// Flip the case of the first ASCII letter in the base64 digest and verify test-connection rejects it.
	flippedDigest := []byte(strings.TrimPrefix(probeOut.Probe.Fingerprint, "SHA256:"))
	for i, ch := range flippedDigest {
		if ch >= 'A' && ch <= 'Z' {
			flippedDigest[i] = ch + ('a' - 'A')
			break
		}
		if ch >= 'a' && ch <= 'z' {
			flippedDigest[i] = ch - ('a' - 'A')
			break
		}
	}
	httpJSON(t, http.MethodPut, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID, adminCookie, map[string]any{
		"name":                 tgtResp.Target.Name,
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        credResp.Credential.ID,
		"host_key_fingerprint": "SHA256:" + string(flippedDigest),
		"max_duration_minutes": 15,
		"require_approval":     true,
		"approvals_required":   1,
	}, http.StatusOK, nil)
	var flippedTest struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID+"/test-connection", adminCookie, nil, http.StatusOK, &flippedTest)
	if flippedTest.Result.OK || flippedTest.Result.HostKeyMatched == nil || *flippedTest.Result.HostKeyMatched {
		t.Fatalf("expected case-flipped base64 SHA-256 fingerprint to fail verification, got %+v", flippedTest.Result)
	}

	// Pin the exact fingerprint and verify test-connection & bastion ticket succeed!
	httpJSON(t, http.MethodPut, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID, adminCookie, map[string]any{
		"name":                 tgtResp.Target.Name,
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        credResp.Credential.ID,
		"host_key_fingerprint": probeOut.Probe.Fingerprint,
		"max_duration_minutes": 15,
		"require_approval":     true,
		"approvals_required":   1,
	}, http.StatusOK, nil)
	var okTest struct {
		Result sshproxy.ConnectionTestResult `json:"result"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtResp.Target.ID+"/test-connection", adminCookie, nil, http.StatusOK, &okTest)
	if !okTest.Result.OK || okTest.Result.HostKeyMatched == nil || !*okTest.Result.HostKeyMatched {
		t.Fatalf("expected exact base64 SHA-256 fingerprint to succeed, got %+v", okTest.Result)
	}

	var tickResp struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusCreated, &tickResp)
	if !strings.HasPrefix(tickResp.Ticket.Token, "bstr_") {
		t.Fatalf("expected valid bastion ticket after pinning host key, got %+v", tickResp.Ticket)
	}
}
