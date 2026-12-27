package sshproxy_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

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

func TestSessionBannerConfigParsing(t *testing.T) {
	// Default ISM-0408 banner when unset.
	cfg, err := config.Load(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.SessionBanner != config.DefaultSessionBanner || !strings.Contains(cfg.SessionBanner, "AUTHORISED USE ONLY") {
		t.Fatalf("expected default ISM-0408 banner, got %q", cfg.SessionBanner)
	}

	// Custom banner with escaped newlines.
	cfgCustom, err := config.Load(func(k string) (string, bool) {
		if k == "SLIPRAIL_SESSION_BANNER" {
			return `AU GOVT SYSTEM\nRecorded by Sliprail`, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("Load custom: %v", err)
	}
	if cfgCustom.SessionBanner != "AU GOVT SYSTEM\nRecorded by Sliprail" {
		t.Fatalf("unexpected custom banner: %q", cfgCustom.SessionBanner)
	}

	// Explicitly disabled via off/none/false.
	for _, disableVal := range []string{"off", "NONE", "False"} {
		cfgOff, err := config.Load(func(k string) (string, bool) {
			if k == "SLIPRAIL_SESSION_BANNER" {
				return disableVal, true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("Load disabled (%s): %v", disableVal, err)
		}
		if cfgOff.SessionBanner != "" {
			t.Fatalf("expected empty banner for %q, got %q", disableVal, cfgOff.SessionBanner)
		}
	}
}

func TestISM1565LegalBannerPresentedOverWebSocketAndNativeBastion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-banner-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "banner-test-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "banner.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	customNotice := "OFFICIAL: Sensitive Australian infrastructure. All sessions recorded."
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1",
		OrgName:           "Acme IT AU",
		DataResidency:     "Australia (Sydney)",
		DBPath:            dbPath,
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		MaxRecordingBytes: 1024 * 1024,
		SSHListenAddr:     "127.0.0.1:0",
		SessionBanner:     customNotice,
		VaultKey:          key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)

	bastionLn, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start native SSH bastion: %v", err)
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
		"name":     "banner-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "banner-test-password",
	}, http.StatusCreated, &credResp)

	var targetResp struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-banner-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             1,
		"credential_id":        credResp.Credential.ID,
		"max_duration_minutes": 30,
		"require_approval":     true,
		"approvals_required":   1,
	}, http.StatusCreated, &targetResp)

	var reqResp struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        targetResp.Target.ID,
		"duration_minutes": 15,
		"reason":           "Verify ISM-0408 session banner delivery",
	}, http.StatusCreated, &reqResp)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/approve", appCookie, map[string]string{
		"note": "Approved",
	}, http.StatusOK, &reqResp)

	// 1. WebSocket SSH session: verify browser output + recorded .cast contain the ISM-0408 notice.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqResp.Request.ID
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": {opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	var wsSessionID string
	var wsOutput strings.Builder
	go func() {
		time.Sleep(250 * time.Millisecond)
		exitMsg, _ := json.Marshal(map[string]any{"type": "input", "data": "exit\r"})
		_ = wsConn.Write(ctx, websocket.MessageText, exitMsg)
	}()
	for {
		readCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		_, raw, rErr := wsConn.Read(readCtx)
		rCancel()
		if rErr != nil {
			break
		}
		var msg struct {
			Type      string `json:"type"`
			Data      string `json:"data"`
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(raw, &msg)
		if msg.Type == "session" {
			wsSessionID = msg.SessionID
		}
		if msg.Type == "output" {
			wsOutput.WriteString(msg.Data)
		}
		if msg.Type == "terminated" {
			break
		}
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "done")

	if !strings.Contains(wsOutput.String(), customNotice) || !strings.Contains(wsOutput.String(), "[SLIPRAIL NOTICE]") {
		t.Fatalf("expected WebSocket output to contain ISM-0408 notice, got %q", wsOutput.String())
	}
	if wsSessionID == "" {
		t.Fatalf("expected session_id from WebSocket session")
	}

	wsCastBytes, _, err := readBack(pamSvc, wsSessionID)
	if err != nil {
		t.Fatalf("read ws recording: %v", err)
	}
	if !strings.Contains(string(wsCastBytes), "Legal notice shown (ISM-0408)") || !strings.Contains(string(wsCastBytes), customNotice) {
		t.Fatalf("expected .cast recording to capture ISM-0408 banner and forensic marker, got:\n%s", string(wsCastBytes))
	}

	// 2. Native SSH Bastion: verify RFC 4252 BannerCallback AND PTY stream receive the banner.
	var tickResp struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusCreated, &tickResp)

	var receivedSSHBanner string
	bClient, err := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
		User:            tickResp.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback: func(msg string) error {
			receivedSSHBanner = msg
			return nil
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial bastion: %v", err)
	}
	defer bClient.Close()

	if !strings.Contains(receivedSSHBanner, customNotice) {
		t.Fatalf("expected SSH_MSG_USERAUTH_BANNER to contain %q, got %q", customNotice, receivedSSHBanner)
	}

	bSes, err := bClient.NewSession()
	if err != nil {
		t.Fatalf("bastion new session: %v", err)
	}
	defer bSes.Close()
	if err := bSes.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		t.Fatalf("bastion pty: %v", err)
	}
	bIn, _ := bSes.StdinPipe()
	bOut, _ := bSes.StdoutPipe()
	if err := bSes.Shell(); err != nil {
		t.Fatalf("bastion shell: %v", err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(bIn, "exit\r")
	}()
	ptyOut, _ := io.ReadAll(bOut)
	if !strings.Contains(string(ptyOut), "[SLIPRAIL NOTICE]") || !strings.Contains(string(ptyOut), customNotice) {
		t.Fatalf("expected native bastion PTY output to include notice banner, got %q", string(ptyOut))
	}

	// 3. Disable banner at runtime and verify no banner is emitted on next bastion connect.
	cfg.SessionBanner = ""
	var tickOffResp struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusCreated, &tickOffResp)

	receivedOffBanner := ""
	bClientOff, err := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
		User:            tickOffResp.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback: func(msg string) error {
			receivedOffBanner = msg
			return nil
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial bastion with banner off: %v", err)
	}
	bClientOff.Close()
	if receivedOffBanner != "" {
		t.Fatalf("expected no SSH banner when SLIPRAIL_SESSION_BANNER=off, got %q", receivedOffBanner)
	}
}
