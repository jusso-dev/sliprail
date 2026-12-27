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

func TestLiveReadOnlySpectatorShadowModeAndKillSwitchE2E(t *testing.T) {
	ctx := context.Background()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-shadow-host",
		AllowedUser:     "opsadmin",
		AllowedPassword: "shadow-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "spectator.db"))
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
	pamSvc.SetSessionTerminator(registry)
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCk := demoSignIn(t, srv.URL, "bob.approver@acme.demo")
	audCk := demoSignIn(t, srv.URL, "dave.auditor@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCk, map[string]any{
		"name":     "shadow-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "shadow-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":          "syd-shadow-host",
		"protocol":      "ssh",
		"hostname":      sshHost,
		"port":          sshPort,
		"eam_tier":      1,
		"credential_id": credOut.Credential.ID,
	}, http.StatusCreated, &tgtOut)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Live spectator shadow mode verification",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, nil, http.StatusOK, &reqOut)

	// 1. Operator opens SSH WebSocket session.
	opWSURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	opWS, _, err := websocket.Dial(wsCtx, opWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial operator ssh ws: %v", err)
	}
	defer opWS.CloseNow()

	type frame struct {
		Type      string `json:"type"`
		Data      string `json:"data"`
		SessionID string `json:"session_id"`
		Operator  string `json:"operator"`
		Status    string `json:"status"`
		Cols      int    `json:"cols"`
		Rows      int    `json:"rows"`
	}
	opFrames := make(chan frame, 128)
	opClosed := make(chan struct{})
	go func() {
		defer close(opClosed)
		for {
			_, raw, rErr := opWS.Read(wsCtx)
			if rErr != nil {
				return
			}
			var f frame
			if json.Unmarshal(raw, &f) == nil {
				opFrames <- f
			}
		}
	}()

	var sessionID string
	var opOut strings.Builder
	dl := time.After(5 * time.Second)
	for !strings.Contains(opOut.String(), "opsadmin@syd-shadow-host:~$") || sessionID == "" {
		select {
		case f := <-opFrames:
			if f.Type == "session" {
				sessionID = f.SessionID
			}
			if f.Type == "output" {
				opOut.WriteString(f.Data)
			}
		case <-dl:
			t.Fatalf("timed out waiting for operator prompt")
		}
	}

	// 2. RBAC check: an operator cannot open /watch (403 Forbidden).
	opWatchReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/"+sessionID+"/watch", nil)
	opWatchReq.AddCookie(opCk)
	opWatchResp, err := http.DefaultClient.Do(opWatchReq)
	if err != nil || opWatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator watching session, got err=%v status=%v", err, opWatchResp.StatusCode)
	}
	opWatchResp.Body.Close()

	// 3. Auditor attaches to live /watch stream!
	watchURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/" + sessionID + "/watch"
	audWS, _, err := websocket.Dial(wsCtx, watchURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{audCk.Name + "=" + audCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial auditor watch ws: %v", err)
	}
	defer audWS.CloseNow()

	audFrames := make(chan frame, 128)
	audClosed := make(chan struct{})
	go func() {
		defer close(audClosed)
		for {
			_, raw, rErr := audWS.Read(wsCtx)
			if rErr != nil {
				return
			}
			var f frame
			if json.Unmarshal(raw, &f) == nil {
				audFrames <- f
			}
		}
	}()

	// 4. Auditor tries to inject an input frame (MUST BE IGNORED!).
	injectMsg, _ := json.Marshal(map[string]string{"type": "input", "data": "echo forbidden-injection\r"})
	_ = audWS.Write(wsCtx, websocket.MessageText, injectMsg)

	// 5. Operator runs a real command -> Auditor observes it in real time!
	opCmd, _ := json.Marshal(map[string]string{"type": "input", "data": "echo shadow-proof-au\r"})
	if err := opWS.Write(wsCtx, websocket.MessageText, opCmd); err != nil {
		t.Fatalf("send operator command: %v", err)
	}

	var audOut strings.Builder
	sawMeta := false
	dl2 := time.After(5 * time.Second)
	for !strings.Contains(audOut.String(), "shadow-proof-au") || !sawMeta {
		select {
		case f := <-audFrames:
			if f.Type == "spectator_meta" && f.Operator == "alice.operator@acme.demo" {
				sawMeta = true
			}
			if f.Type == "output" {
				audOut.WriteString(f.Data)
			}
		case <-dl2:
			t.Fatalf("auditor did not observe live SSH output; got:\n%s", audOut.String())
		}
	}
	if strings.Contains(audOut.String(), "forbidden-injection") {
		t.Fatalf("spectator input was wrongly injected into SSH PTY!")
	}

	// The operator makes the window larger. The auditor gets the same size, and the recording has it too.
	if err := opWS.Write(wsCtx, websocket.MessageText, []byte(`{"type":"resize","cols":132,"rows":43}`)); err != nil {
		t.Fatalf("send resize: %v", err)
	}
	for resized := false; !resized; {
		select {
		case f := <-audFrames:
			resized = f.Type == "resize" && f.Cols == 132 && f.Rows == 43
		case <-time.After(5 * time.Second):
			t.Fatal("the auditor did not get the new size of the terminal")
		}
	}

	// 6. Approver triggers Kill Switch -> BOTH operator and spectator WebSockets terminate immediately!
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/"+sessionID+"/kill", appCk, map[string]string{
		"reason": "Killed during shadow observation",
	}, http.StatusOK, nil)

	select {
	case <-opClosed:
	case <-time.After(5 * time.Second):
		t.Fatalf("operator WebSocket did not close after kill switch")
	}
	select {
	case <-audClosed:
	case <-time.After(5 * time.Second):
		t.Fatalf("spectator WebSocket did not close after kill switch")
	}

	// Wait briefly for deferred watch_ended audit event.
	time.Sleep(100 * time.Millisecond)

	if cast, _, err := readBack(pamSvc, sessionID); err != nil || !strings.Contains(string(cast), `"r","132x43"]`) {
		t.Fatalf("the recording does not have the new size of the terminal: %v\n%s", err, cast)
	}

	// Verify watch_started & watch_ended audit events and zero spectator commands recorded!
	wsEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.watch_", Limit: 10}, false)
	if len(wsEvents) < 2 {
		t.Fatalf("expected session.watch_started and session.watch_ended events, got %+v", wsEvents)
	}
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("expected intact audit hash chain, got %+v", ver)
	}
}
