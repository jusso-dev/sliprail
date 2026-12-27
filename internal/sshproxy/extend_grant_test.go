package sshproxy_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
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

func TestLiveGrantExtensionReArmsActiveSSHSessionTimer(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-extend-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "extend-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "extend.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1",
		OrgName:           "Acme IT AU",
		DataResidency:     "Australia (Sydney)",
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		MaxRecordingBytes: 1024 * 1024,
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
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "extend-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "extend-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-extend-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"eam_tier":             1,
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 30,
		"allow_break_glass":    true,
	}, http.StatusCreated, &tgtOut)

	// 1. Break-glass grants must NEVER be extendable (400).
	var bgOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/break-glass", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Break-glass extension guard test",
		"ticket_ref":       "INC-2026-EXT1",
	}, http.StatusCreated, &bgOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+bgOut.Request.ID+"/extend", appCookie, map[string]any{
		"add_minutes": 10,
		"note":        "Should fail on break-glass",
	}, http.StatusBadRequest, nil)

	// 2. Standard grant for Alice (10 min initially, target cap 30 min).
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Live grant extension test",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "Approved"}, http.StatusOK, nil)

	// Exceeding max_duration_minutes (30m) must fail (400).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/extend", appCookie, map[string]any{
		"add_minutes": 25,
		"note":        "Exceeds 30m cap",
	}, http.StatusBadRequest, nil)

	// Tighten expires_at in SQLite to 1.2s from now so we can prove the in-session expiry timer gets re-armed!
	shortExp := store.FormatTime(time.Now().UTC().Add(1200 * time.Millisecond))
	if _, err := st.DB().ExecContext(ctx, `UPDATE access_requests SET expires_at = ? WHERE id = ?`, shortExp, reqOut.Request.ID); err != nil {
		t.Fatalf("shorten grant expiry: %v", err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("dial ssh ws: %v", err)
	}
	defer conn.CloseNow()

	type wsMsg struct {
		Type      string `json:"type"`
		Data      string `json:"data"`
		ExpiresAt string `json:"expires_at"`
		SessionID string `json:"session_id"`
	}
	msgs := make(chan wsMsg, 64)
	go func() {
		for {
			_, data, rErr := conn.Read(wsCtx)
			if rErr != nil {
				return
			}
			var m wsMsg
			if json.Unmarshal(data, &m) == nil {
				msgs <- m
			}
		}
	}()

	// Wait for prompt.
	var out strings.Builder
	for !strings.Contains(out.String(), "syd-extend-01:~$") {
		select {
		case m := <-msgs:
			if m.Type == "output" {
				out.WriteString(m.Data)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for shell prompt")
		}
	}

	// Approver extends the grant by +10 minutes BEFORE the 1.2s deadline fires!
	var extOut struct {
		Request          pam.AccessRequest `json:"request"`
		SessionsExtended int               `json:"sessions_extended"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/extend", appCookie, map[string]any{
		"add_minutes": 10,
		"note":        "Database patching needs extra 10 minutes",
	}, http.StatusOK, &extOut)
	if extOut.SessionsExtended != 1 {
		t.Fatalf("expected 1 live session extended, got %d", extOut.SessionsExtended)
	}

	// Confirm browser received grant_extended frame with updated expiry!
	gotExtendedFrame := false
	deadline := time.After(2 * time.Second)
	for !gotExtendedFrame {
		select {
		case m := <-msgs:
			if m.Type == "grant_extended" && m.ExpiresAt == extOut.Request.ExpiresAt {
				gotExtendedFrame = true
			}
		case <-deadline:
			t.Fatalf("did not receive grant_extended WebSocket frame")
		}
	}

	// Sleep PAST the original 1.2s expiry deadline and confirm the live SSH session is STILL ALIVE!
	time.Sleep(1500 * time.Millisecond)
	p, _ := json.Marshal(map[string]string{"type": "input", "data": "whoami\r"})
	if err := conn.Write(wsCtx, websocket.MessageText, p); err != nil {
		t.Fatalf("write whoami past original expiry failed (timer was not re-armed!): %v", err)
	}
	out.Reset()
	cmdDeadline := time.After(3 * time.Second)
	for !strings.Contains(out.String(), "opsadmin") {
		select {
		case m := <-msgs:
			if m.Type == "output" {
				out.WriteString(m.Data)
			}
		case <-cmdDeadline:
			t.Fatalf("session did not execute whoami past original expiry; output=%q", out.String())
		}
	}

	pExit, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
	_ = conn.Write(wsCtx, websocket.MessageText, pExit)

	// Confirm access.extended audit event was logged.
	extEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "access.extended"}, true)
	if err != nil || len(extEvents) == 0 {
		t.Fatalf("expected access.extended audit event, got err=%v count=%d", err, len(extEvents))
	}
}
