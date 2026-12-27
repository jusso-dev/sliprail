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

func TestEffectiveIdleTimeoutStrictestWins(t *testing.T) {
	cases := []struct {
		global        time.Duration
		targetMinutes int
		want          time.Duration
	}{
		{15 * time.Minute, 0, 15 * time.Minute},
		{15 * time.Minute, 5, 5 * time.Minute},
		{10 * time.Minute, 20, 10 * time.Minute}, // strictest-wins prevents weakening org ceiling
		{0, 5, 5 * time.Minute},
		{0, 0, 0},
	}
	for _, tc := range cases {
		if got := sshproxy.EffectiveIdleTimeout(tc.global, tc.targetMinutes); got != tc.want {
			t.Fatalf("EffectiveIdleTimeout(%s, %d) = %s, want %s", tc.global, tc.targetMinutes, got, tc.want)
		}
	}
}

func TestPerTargetIdleTimeoutPersistedExportedAndAudited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-idle-tier0",
		AllowedUser:     "opsadmin",
		AllowedPassword: "idle-override-pass",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "idle.db"))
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
		SSHIdleTimeout:    15 * time.Minute,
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
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCk := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credResp struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{
		"name":     "idle-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "idle-override-pass",
	}, http.StatusCreated, &credResp)

	// Invalid idle_timeout_minutes > 60 must be rejected.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "bad-idle-target",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"idle_timeout_minutes": 90,
	}, http.StatusBadRequest, nil)

	// Valid stricter 5-minute idle timeout override on Tier 0 target.
	var tgtResp struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-idle-tier0",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"credential_id":        credResp.Credential.ID,
		"max_duration_minutes": 30,
		"idle_timeout_minutes": 5,
		"require_approval":     true,
		"approvals_required":   1,
	}, http.StatusCreated, &tgtResp)
	if tgtResp.Target.IdleTimeoutMinutes != 5 {
		t.Fatalf("expected idle_timeout_minutes=5 persisted, got %d", tgtResp.Target.IdleTimeoutMinutes)
	}

	// Verify GitOps export preserves idle_timeout_minutes.
	var expBundle pam.TargetExportBundle
	httpJSON(t, http.MethodGet, srv.URL+"/api/v1/targets/export", adminCk, nil, http.StatusOK, &expBundle)
	if len(expBundle.Targets) != 1 || expBundle.Targets[0].IdleTimeoutMinutes == nil || *expBundle.Targets[0].IdleTimeoutMinutes != 5 {
		t.Fatalf("expected exported target idle_timeout_minutes=5, got %+v", expBundle.Targets)
	}

	// Open a WebSocket SSH session and verify session.started audits effective_idle_timeout_seconds=300 (5m).
	var reqResp struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtResp.Target.ID,
		"duration_minutes": 15,
		"ticket_ref":       "CHG-2026-IDL5",
		"reason":           "Verify per-target idle timeout audit",
	}, http.StatusCreated, &reqResp)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/approve", appCk, map[string]string{
		"note": "Approved",
	}, http.StatusOK, &reqResp)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqResp.Request.ID
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": {opCk.String()}},
	})
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		exitMsg, _ := json.Marshal(map[string]any{"type": "input", "data": "exit\r"})
		_ = wsConn.Write(ctx, websocket.MessageText, exitMsg)
	}()
	for {
		rCtx, rCancel := context.WithTimeout(ctx, 4*time.Second)
		_, raw, rErr := wsConn.Read(rCtx)
		rCancel()
		if rErr != nil {
			break
		}
		var m struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(raw, &m)
		if m.Type == "terminated" {
			break
		}
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "done")

	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.started"}, false)
	if err != nil || len(events) != 1 {
		t.Fatalf("expected 1 session.started event, got len=%d err=%v", len(events), err)
	}
	if v, ok := events[0].Details["effective_idle_timeout_seconds"].(float64); !ok || int(v) != 300 {
		t.Fatalf("expected effective_idle_timeout_seconds=300 in session.started audit, got %+v", events[0].Details)
	}
}
