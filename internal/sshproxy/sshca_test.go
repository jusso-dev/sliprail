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

func TestEphemeralSSHUserCAZeroStaticCredentialsE2E(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "sshca.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	_, _ = rand.Read(key1)
	_, _ = rand.Read(key2)

	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key1,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c1, _ := vault.NewCipher(key1)
	credBroker := broker.NewBroker(st, c1, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key1)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	// 1. Operators cannot initialise SSH CA (403).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/ssh-ca/init", opCookie, nil, http.StatusForbidden, nil)

	// 2. Admin initialises SSH User CA; verify zero private key leakage in raw JSON response.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/ssh-ca/init", nil)
	req.AddCookie(adminCookie)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 init ssh ca, got %d: %s", resp.StatusCode, string(rawBody))
	}
	if strings.Contains(string(rawBody), "PRIVATE KEY") {
		t.Fatalf("SSH CA response leaked private key material!")
	}
	var caOut struct {
		SSHCA broker.SSHCAPublicInfo `json:"ssh_ca"`
	}
	if err := json.Unmarshal(rawBody, &caOut); err != nil {
		t.Fatalf("decode ssh ca response: %v", err)
	}
	if !caOut.SSHCA.Initialised || !strings.HasPrefix(caOut.SSHCA.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected SSH CA info: %+v", caOut.SSHCA)
	}
	caPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caOut.SSHCA.PublicKey))
	if err != nil {
		t.Fatalf("parse CA public key: %v", err)
	}

	// 3. Boot a real SSH-2 server trusting ONLY Sliprail's User CA (no password, no static authorized_keys!).
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:    "127.0.0.1:0",
		Hostname:      "syd-zero-static-ca",
		AllowedUser:   "opsadmin",
		TrustedUserCA: caPubKey,
	})
	if err != nil {
		t.Fatalf("start CA-backed demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	// 4. Register an SSH target with use_ssh_ca=true and NO credential_id!
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-zero-static-ca",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"host_key_fingerprint": sshd.HostKeyFingerprint(),
		"use_ssh_ca":           true,
		"ssh_cert_principal":   "opsadmin",
		"max_duration_minutes": 15,
	}, http.StatusCreated, &tgtOut)

	// 5. Request & approve JIT access, then establish a real WebSocket-to-SSH session using a short-lived certificate.
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"ticket_ref":       "CHG-2026-CA01",
		"reason":           "Verify zero-static-secret ephemeral SSH CA certificate login",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{
		"note": "Approved for CA test",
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

	var output strings.Builder
	sentWhoami := false
	sentExit := false
	for {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type    string `json:"type"`
			Data    string `json:"data"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "error" {
			t.Fatalf("unexpected ws error during SSH CA session: %s", msg.Message)
		}
		if msg.Type == "output" {
			output.WriteString(msg.Data)
			if !sentWhoami && strings.Contains(output.String(), "syd-zero-static-ca:~$") {
				sentWhoami = true
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "whoami\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			} else if sentWhoami && !sentExit && strings.Contains(output.String(), "\r\nopsadmin\r\n") {
				sentExit = true
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			}
		}
	}
	if !sentExit {
		t.Fatalf("ephemeral SSH CA session did not complete cleanly; output=%q", output.String())
	}

	// Verify ssh_ca.cert_issued was logged, certs_issued counter incremented, and certificate ledger endpoint works.
	var caAfter struct {
		SSHCA broker.SSHCAPublicInfo `json:"ssh_ca"`
	}
	httpJSON(t, http.MethodGet, srv.URL+"/api/v1/ssh-ca/public-key", adminCookie, nil, http.StatusOK, &caAfter)
	if caAfter.SSHCA.CertsIssued != 1 {
		t.Fatalf("expected certs_issued=1, got %d", caAfter.SSHCA.CertsIssued)
	}
	// Operator cannot inspect the CA certificate ledger (403); admin can.
	httpJSON(t, http.MethodGet, srv.URL+"/api/v1/ssh-ca/certificates", opCookie, nil, http.StatusForbidden, nil)
	var certLedger struct {
		Certificates []broker.IssuedSSHCertRecord `json:"certificates"`
	}
	httpJSON(t, http.MethodGet, srv.URL+"/api/v1/ssh-ca/certificates", adminCookie, nil, http.StatusOK, &certLedger)
	if len(certLedger.Certificates) != 1 || certLedger.Certificates[0].Serial != 1 || certLedger.Certificates[0].Principal != "opsadmin" || !certLedger.Certificates[0].Active {
		t.Fatalf("unexpected issued certificate ledger: %+v", certLedger.Certificates)
	}

	// 6. Negative test: rotating the SSH User CA key causes the server still trusting the old CA to reject new certs.
	var rotatedOut struct {
		SSHCA broker.SSHCAPublicInfo `json:"ssh_ca"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/ssh-ca/rotate", adminCookie, nil, http.StatusOK, &rotatedOut)
	if rotatedOut.SSHCA.Fingerprint == caOut.SSHCA.Fingerprint {
		t.Fatalf("expected rotated CA fingerprint to change")
	}

	wsConn2, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("dial ssh ws after CA rotation: %v", err)
	}
	defer wsConn2.CloseNow()
	sawAuthFail := false
	for {
		_, data, rErr := wsConn2.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "error" && strings.Contains(msg.Message, "did not accept the certificate of Sliprail") {
			sawAuthFail = true
			break
		}
	}
	if !sawAuthFail {
		t.Fatalf("expected upstream sshd trusting old CA to reject certificate signed by rotated CA")
	}

	// 7. Verify vault master key rotation atomically re-encrypts ssh_ca_keys so signing continues working under key2.
	if _, err := broker.RotateMasterKey(ctx, st, auditLog, key1, key2); err != nil {
		t.Fatalf("RotateMasterKey with initialised SSH CA failed: %v", err)
	}
	c2, _ := vault.NewCipher(key2)
	b2 := broker.NewBroker(st, c2, auditLog)
	issued, err := b2.IssueEphemeralUserCert(
		ctx,
		broker.ActorContext{UserID: "u1", Email: "alice.operator@acme.demo", Role: "operator"},
		"opsadmin", tgtOut.Target.ID, tgtOut.Target.Name, "ses-post-rot", reqOut.Request.ID, time.Now().UTC().Add(5*time.Minute),
	)
	if err != nil || issued.Signer == nil {
		t.Fatalf("expected SSH CA signing to work seamlessly after vault master key rotation, got err=%v", err)
	}
	// Verify strict least-privilege certificate extensions (permit-pty ONLY; no permit-user-rc, port, agent, or X11 forwarding).
	sshCert, ok := issued.Signer.PublicKey().(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate public key, got %T", issued.Signer.PublicKey())
	}
	if len(sshCert.Extensions) != 1 {
		t.Fatalf("expected exactly 1 extension (permit-pty), got %+v", sshCert.Extensions)
	}
	if _, hasPTY := sshCert.Extensions["permit-pty"]; !hasPTY {
		t.Fatalf("expected permit-pty extension, got %+v", sshCert.Extensions)
	}
	for _, forbidden := range []string{"permit-user-rc", "permit-port-forwarding", "permit-agent-forwarding", "permit-X11-forwarding"} {
		if _, found := sshCert.Extensions[forbidden]; found {
			t.Fatalf("forbidden SSH certificate extension %q must not be granted", forbidden)
		}
	}

	// 8. Verify unbroken hash-chained audit ledger.
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after SSH CA E2E: err=%v ver=%+v", err, ver)
	}
}
