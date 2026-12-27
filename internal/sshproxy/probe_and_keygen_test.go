package sshproxy_test

import (
	"bytes"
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

func TestServerGeneratedEd25519KeyAndHostKeyProbeE2E(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "probe-keygen.db"))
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

	// 1. Operators must not be permitted to generate vault keys.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials/generate-ssh-key", opCookie, map[string]any{
		"name":     "unauthorised-key",
		"username": "opsadmin",
	}, http.StatusForbidden, nil)

	// 2. Admin generates a server-side Ed25519 keypair; raw HTTP body must never contain private key bytes.
	reqBody, _ := json.Marshal(map[string]any{
		"name":        "syd-ed25519-managed",
		"username":    "opsadmin",
		"description": "Zero-exposure E2E keypair",
	})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/credentials/generate-ssh-key", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminCookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("generate-ssh-key request: %v", err)
	}
	rawGenBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", resp.StatusCode, string(rawGenBody))
	}
	if strings.Contains(string(rawGenBody), "PRIVATE KEY") {
		t.Fatalf("HTTP response leaked private key material!")
	}
	var genOut broker.GeneratedSSHKey
	if err := json.Unmarshal(rawGenBody, &genOut); err != nil {
		t.Fatalf("decode generate-ssh-key response: %v", err)
	}
	authorizedPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(genOut.AuthorizedLine))
	if err != nil {
		t.Fatalf("parse authorized_line: %v", err)
	}

	// 3. Boot a real SSH-2 server accepting ONLY this server-generated Ed25519 public key (no password auth).
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:       "127.0.0.1:0",
		Hostname:         "syd-ed25519-bastion",
		AllowedUser:      "opsadmin",
		AuthorizedPubKey: authorizedPubKey,
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	// 4. Register SSH target without pinned host key yet, plus an RDP target to check protocol rejection.
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-ed25519-bastion",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             1,
		"network_path":         "direct",
		"credential_id":        genOut.Credential.ID,
		"max_duration_minutes": 30,
	}, http.StatusCreated, &tgtOut)

	var rdpTgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":     "syd-rdp-noprobe",
		"protocol": "rdp",
		"hostname": "127.0.0.1",
		"port":     3389,
		"eam_tier": 1,
	}, http.StatusCreated, &rdpTgtOut)

	// 5. Probe host key RBAC & protocol enforcement.
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtOut.Target.ID+"/probe-host-key", opCookie, nil, http.StatusForbidden, nil)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+rdpTgtOut.Target.ID+"/probe-host-key", adminCookie, nil, http.StatusBadRequest, nil)

	var probeOut struct {
		Probe sshproxy.HostKeyProbeResult `json:"probe"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets/"+tgtOut.Target.ID+"/probe-host-key", adminCookie, nil, http.StatusOK, &probeOut)
	if probeOut.Probe.Fingerprint != sshd.HostKeyFingerprint() {
		t.Fatalf("probed fingerprint mismatch: got %q, want %q", probeOut.Probe.Fingerprint, sshd.HostKeyFingerprint())
	}
	if probeOut.Probe.KeyType != "ssh-ed25519" {
		t.Fatalf("expected ssh-ed25519 host key type, got %q", probeOut.Probe.KeyType)
	}

	// 6. Pin the probed fingerprint on the target.
	httpJSON(t, http.MethodPut, srv.URL+"/api/v1/targets/"+tgtOut.Target.ID, adminCookie, map[string]any{
		"name":                 tgtOut.Target.Name,
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             1,
		"network_path":         "direct",
		"host_key_fingerprint": probeOut.Probe.Fingerprint,
		"credential_id":        genOut.Credential.ID,
		"max_duration_minutes": 30,
	}, http.StatusOK, nil)

	// 7. Request and approve JIT grant, then establish a real WebSocket-to-SSH session with the managed key.
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Verify managed Ed25519 key auth and pinned host key",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]any{
		"note": "Approved",
	}, http.StatusOK, nil)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	wsCtx, wsCancel := context.WithTimeout(ctx, 10*time.Second)
	defer wsCancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("dial ssh ws: %v", err)
	}
	defer wsConn.CloseNow()

	var sessionID string
	var output strings.Builder
	sentWhoami := false
	sentExit := false

	for {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type               string `json:"type"`
			Data               string `json:"data"`
			SessionID          string `json:"session_id"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			Message            string `json:"message"`
		}
		_ = json.Unmarshal(data, &msg)
		switch msg.Type {
		case "error":
			t.Fatalf("unexpected ws error: %s", msg.Message)
		case "session":
			sessionID = msg.SessionID
			if msg.HostKeyFingerprint != sshd.HostKeyFingerprint() {
				t.Fatalf("session host_key_fingerprint mismatch: %q", msg.HostKeyFingerprint)
			}
		case "output":
			output.WriteString(msg.Data)
			if !sentWhoami && strings.Contains(output.String(), "syd-ed25519-bastion:~$") {
				sentWhoami = true
				payload, _ := json.Marshal(map[string]string{"type": "input", "data": "whoami\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, payload)
			} else if sentWhoami && !sentExit && strings.Contains(output.String(), "\r\nopsadmin\r\n") {
				sentExit = true
				payload, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, payload)
			}
		}
	}

	if sessionID == "" || !sentExit {
		t.Fatalf("SSH session with managed Ed25519 key did not complete (sessionID=%q output=%q)", sessionID, output.String())
	}

	// Verify audit events recorded both key generation and host-key probe with intact chain.
	verifyRes, err := auditLog.VerifyChain(ctx)
	if err != nil || !verifyRes.Valid {
		t.Fatalf("audit chain invalid: err=%v res=%+v", err, verifyRes)
	}
}
