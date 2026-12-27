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

func TestExclusiveTargetSessionLockEnforcement(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-exclusive-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "excl-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "excl.db"))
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
		"name":     "excl-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "excl-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-exclusive-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"eam_tier":             0,
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 15,
		"require_ticket":       false,
		"exclusive_session":    true,
	}, http.StatusCreated, &tgtOut)
	if !tgtOut.Target.ExclusiveSession {
		t.Fatalf("expected exclusive_session=true on created target")
	}

	// Grant 1 for Alice, Grant 2 for Bob (approved by Carol).
	var grant1, grant2 struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Exclusive lock session 1",
	}, http.StatusCreated, &grant1)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+grant1.Request.ID+"/approve", appCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", appCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Exclusive lock session 2",
	}, http.StatusCreated, &grant2)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+grant2.Request.ID+"/approve", adminCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

	// 1. Alice opens an exclusive live SSH session.
	wsURL1 := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + grant1.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn1, _, err := websocket.Dial(wsCtx, wsURL1, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("dial first exclusive session: %v", err)
	}

	// Wait until session banner arrives so session 1 is active and registered.
	for {
		_, data, rErr := conn1.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read first session: %v", rErr)
		}
		var msg struct {
			Type string `json:"type"`
			Data string `json:"data"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "output" && strings.Contains(msg.Data, "syd-exclusive-01:~$") {
			break
		}
	}

	// 2. Bob attempts to connect concurrently -> MUST fail with HTTP 409 Conflict!
	wsURL2 := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + grant2.Request.ID
	_, resp2, err2 := websocket.Dial(wsCtx, wsURL2, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{appCookie.String()}},
	})
	if err2 == nil {
		t.Fatalf("expected second concurrent session to fail with 409 Conflict")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusConflict {
		status := 0
		if resp2 != nil {
			status = resp2.StatusCode
		}
		t.Fatalf("expected HTTP 409 Conflict on exclusive target lock, got %d (err=%v)", status, err2)
	}

	// Verify session.exclusive_conflict audit event recorded.
	conflicts, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.exclusive_conflict"}, true)
	if err != nil || len(conflicts) == 0 {
		t.Fatalf("expected session.exclusive_conflict audit event, got err=%v count=%d", err, len(conflicts))
	}

	// 3. Alice cleanly exits; once drained, Bob can connect cleanly!
	p, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
	_ = conn1.Write(wsCtx, websocket.MessageText, p)
	_ = conn1.CloseNow()
	if !registry.WaitIdle(5 * time.Second) {
		t.Fatalf("timed out waiting for first exclusive session to unregister")
	}

	conn2, _, err := websocket.Dial(wsCtx, wsURL2, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{appCookie.String()}},
	})
	if err != nil {
		t.Fatalf("expected second operator to connect after exclusive lock released, got: %v", err)
	}
	defer conn2.CloseNow()
	for {
		_, data, rErr := conn2.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read second session: %v", rErr)
		}
		var msg struct {
			Type string `json:"type"`
			Data string `json:"data"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "output" && strings.Contains(msg.Data, "syd-exclusive-01:~$") {
			pExit, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
			_ = conn2.Write(wsCtx, websocket.MessageText, pExit)
			break
		}
	}
}

func TestRecordingSizeCapAutoTerminatesSession(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-reccap-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "cap-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "cap.db"))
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
		MaxRecordingBytes: 600, // intentionally tight cap to trip on normal command output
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

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "cap-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "cap-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-reccap-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"eam_tier":             1,
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 15,
	}, http.StatusCreated, &tgtOut)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Recording cap auto-termination test",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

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

	var sessionID string
	sentBurst := false
	gotTerminated := false
	for {
		_, data, rErr := conn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type      string `json:"type"`
			Data      string `json:"data"`
			SessionID string `json:"session_id"`
			Status    string `json:"status"`
			Reason    string `json:"reason"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "session" {
			sessionID = msg.SessionID
		}
		if msg.Type == "terminated" {
			gotTerminated = true
		}
		if msg.Type == "output" && !sentBurst && strings.Contains(msg.Data, "syd-reccap-01:~$") {
			sentBurst = true
			// Send a burst of commands whose echoed output exceeds 600 bytes.
			burst := "echo " + strings.Repeat("A", 200) + "\rhelp\runame -a\rhelp\r"
			p, _ := json.Marshal(map[string]string{"type": "input", "data": burst})
			_ = conn.Write(wsCtx, websocket.MessageText, p)
		}
	}
	if !registry.WaitIdle(5 * time.Second) {
		t.Fatalf("timed out waiting for cap-terminated session to drain")
	}
	if sessionID == "" {
		t.Fatalf("missing session ID")
	}

	ses, err := pamSvc.GetSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if ses.Status != pam.SessionKilled || ses.TerminatedBy != "system:recorder" {
		t.Fatalf("expected session killed by system:recorder (gotTerminated=%v), got status=%s by=%s reason=%q",
			gotTerminated, ses.Status, ses.TerminatedBy, ses.TerminationReason)
	}

	// Sealed recording must still verify cleanly against stored SHA-256!
	_, ok, err := readBack(pamSvc, ses.ID)
	if err != nil || !ok {
		t.Fatalf("expected cap-terminated recording SHA-256 valid, ok=%v err=%v", ok, err)
	}

	capEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.recording_cap_reached"}, true)
	if err != nil || len(capEvents) == 0 {
		t.Fatalf("expected session.recording_cap_reached audit event, got err=%v count=%d", err, len(capEvents))
	}
}
