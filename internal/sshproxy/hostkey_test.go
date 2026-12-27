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

func TestSSHProxyRejectsMismatchedPinnedHostKey(t *testing.T) {
	ctx := context.Background()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-hostkey-check",
		AllowedUser:     "opsadmin",
		AllowedPassword: "secret-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "hostkey.db"))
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

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "hostkey-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "secret-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "pinned-host",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"eam_tier":             1,
		"host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"credential_id":        credOut.Credential.ID,
	}, http.StatusCreated, &tgtOut)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Verify strict host key rejection",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, nil, http.StatusOK, &reqOut)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.Name + "=" + opCookie.Value}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer wsConn.CloseNow()

	sawMismatchError := false
	for {
		_, raw, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &msg) == nil && msg.Type == "error" && strings.Contains(msg.Message, "is not the one that was saved") {
			sawMismatchError = true
		}
	}
	if !sawMismatchError {
		t.Fatalf("expected SSH host key mismatch error frame over WebSocket")
	}

	// Verify session.failed audit entry recorded cleanly.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.failed", Limit: 5}, false)
	if err != nil || len(events) == 0 {
		t.Fatalf("expected session.failed audit event after host key mismatch")
	}
}
