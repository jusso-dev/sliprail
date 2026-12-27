package sshproxy_test

import (
	"bufio"
	"bytes"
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

func TestCommandParserHandlesEditingEscapesAndPasswordRedaction(t *testing.T) {
	p := sshproxy.NewCommandParser()

	// Typing with backspace and arrow escape sequences.
	enter := func(keys, echo string) []sshproxy.ExtractedCommand {
		p.ObserveOutput([]byte("\r\n$ "))
		time.Sleep(50 * time.Millisecond)
		p.FeedInput([]byte(keys))
		p.ObserveOutput([]byte(echo))
		return p.FeedInput([]byte("\r"))
	}
	cmds := enter("whoamx\x7fi\x1b[A", "whoami")
	if len(cmds) != 1 || cmds[0].Command != "whoami" || cmds[0].Redacted {
		t.Fatalf("unexpected parsed command: %+v", cmds)
	}

	// Ctrl-C cancels partial input.
	p.FeedInput([]byte("rm -rf /\x03"))
	cmds = enter("ls -la", "ls -la")
	if len(cmds) != 1 || cmds[0].Command != "ls -la" {
		t.Fatalf("expected ls -la after Ctrl-C, got %+v", cmds)
	}

	// Password prompt triggers redaction on next line.
	p.ObserveOutput([]byte("\r\n[sudo] password for opsadmin: "))
	cmds = p.FeedInput([]byte("MySecretSudoPass!2026\r"))
	if len(cmds) != 1 || !cmds[0].Redacted || strings.Contains(cmds[0].Command, "MySecret") {
		t.Fatalf("expected redacted password entry, got %+v", cmds)
	}
}

func TestRealSSHProxyRecordingCommandAuditKillSwitchAndExpiryE2E(t *testing.T) {
	ctx := context.Background()

	// 1. Start a REAL SSH-2 server requiring an ephemeral Ed25519 key.
	_, clientPrivPEM, clientPubKey, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate client ssh key: %v", err)
	}
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:       "127.0.0.1:0",
		Hostname:         "syd-e2e-bastion",
		AllowedUser:      "opsadmin",
		AuthorizedPubKey: clientPubKey,
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	// 2. Start full Sliprail HTTP + WebSocket server.
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "e2e.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1",
		OrgName:           "Acme IT E2E Org",
		DataResidency:     "Australia (Sydney)",
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		AllowSelfApproval: false,
		SessionTTL:        time.Hour,
		VaultKey:          vaultKey,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	c, _ := vault.NewCipher(vaultKey)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, vaultKey)
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)
	sshGateway := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)

	apiSrv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, sshGateway.RegisterRoutes)
	httpSrv := httptest.NewServer(apiSrv)
	defer httpSrv.Close()

	// Helper HTTP calls with cookie auth.
	adminCookie := demoSignIn(t, httpSrv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, httpSrv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, httpSrv.URL, "bob.approver@acme.demo")
	audCookie := demoSignIn(t, httpSrv.URL, "dave.auditor@acme.demo")

	// 3. Admin vaults the SSH private key (operator never sees it) and registers target with pinned host key!
	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":        "e2e-ed25519",
		"provider":    "local",
		"kind":        "ssh_private_key",
		"username":    "opsadmin",
		"private_key": string(clientPrivPEM),
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-e2e-bastion",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"host_key_fingerprint": sshd.HostKeyFingerprint(),
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 30,
	}, http.StatusCreated, &tgtOut)

	// 4. Operator requests JIT access and Approver approves it.
	var grantOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Verify systemd services on Sydney bastion",
		"ticket_ref":       "CHG-2026-9901",
	}, http.StatusCreated, &grantOut)

	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/requests/"+grantOut.Request.ID+"/approve", appCookie, map[string]any{
		"note": "Approved for E2E verification",
	}, http.StatusOK, &grantOut)

	// 5. Operator connects via real WebSocket -> real SSH proxy -> real SSHD server!
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + grantOut.Request.ID + "&cols=100&rows=30"
	wsCtx, wsCancel := context.WithTimeout(ctx, 15*time.Second)
	defer wsCancel()

	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Cookie": []string{opCookie.Name + "=" + opCookie.Value},
		},
	})
	if err != nil {
		t.Fatalf("dial ssh websocket: %v", err)
	}
	defer wsConn.CloseNow()

	// Collect frames asynchronously so we can assert output & session ID.
	type wsFrame struct {
		Type               string `json:"type"`
		Data               string `json:"data"`
		SessionID          string `json:"session_id"`
		HostKeyFingerprint string `json:"host_key_fingerprint"`
		Status             string `json:"status"`
		Reason             string `json:"reason"`
	}

	frames := make(chan wsFrame, 128)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, raw, rErr := wsConn.Read(wsCtx)
			if rErr != nil {
				return
			}
			var f wsFrame
			if json.Unmarshal(raw, &f) == nil {
				frames <- f
			}
		}
	}()

	var sessionID string
	var outputBuf strings.Builder
	waitForOutput := func(substr string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			if strings.Contains(outputBuf.String(), substr) {
				return
			}
			select {
			case f := <-frames:
				if f.Type == "session" {
					sessionID = f.SessionID
					if f.HostKeyFingerprint != sshd.HostKeyFingerprint() {
						t.Fatalf("host key mismatch in session frame: %s", f.HostKeyFingerprint)
					}
				}
				if f.Type == "output" {
					outputBuf.WriteString(f.Data)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSH output %q; accumulated:\n%s", substr, outputBuf.String())
			}
		}
	}

	// Wait for remote SSH banner and prompt.
	waitForOutput("opsadmin@syd-e2e-bastion:~$")
	if sessionID == "" {
		t.Fatalf("expected non-empty session ID from gateway")
	}

	sendInput := func(s string) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"type": "input", "data": s})
		if err := wsConn.Write(wsCtx, websocket.MessageText, b); err != nil {
			t.Fatalf("write ws input: %v", err)
		}
	}

	// Execute real commands, including a sudo password prompt to prove redaction!
	sendInput("whoami\r")
	waitForOutput("opsadmin\r\n")

	sendInput("echo sliprail-sovereign-ok\r")
	waitForOutput("sliprail-sovereign-ok")

	sendInput("sudo systemctl status sshd\r")
	waitForOutput("[sudo] password for opsadmin:")

	sendInput("TopSecretSudoPassword!99\r")
	waitForOutput("sudo: systemctl status sshd: not available")

	// Send resize frame too.
	resizeMsg, _ := json.Marshal(map[string]any{"type": "resize", "cols": 132, "rows": 40})
	_ = wsConn.Write(wsCtx, websocket.MessageText, resizeMsg)

	// 6. Test the LIVE KILL SWITCH: approver kills the active session immediately!
	var killOut struct {
		Session pam.PAMSession `json:"session"`
	}
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/sessions/"+sessionID+"/kill", appCookie, map[string]any{
		"reason": "Emergency change freeze activated",
	}, http.StatusOK, &killOut)

	// WebSocket connection must close swiftly after kill switch.
	select {
	case <-readDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("expected WebSocket to terminate immediately after kill switch")
	}

	// Wait briefly for server goroutine to seal recording and finalise DB row.
	var finalSes struct {
		Session pam.PAMSession `json:"session"`
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		httpJSON(t, http.MethodGet, httpSrv.URL+"/api/v1/sessions/"+sessionID, audCookie, nil, http.StatusOK, &finalSes)
		if finalSes.Session.RecordingSHA256 != "" && finalSes.Session.Status == pam.SessionKilled {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalSes.Session.Status != pam.SessionKilled || finalSes.Session.RecordingSHA256 == "" || finalSes.Session.RecordingBytes <= 0 {
		t.Fatalf("expected killed session with sealed recording, got %+v", finalSes.Session)
	}

	// 7. Verify command audit log recorded commands AND redacted the sudo password!
	var cmdsOut struct {
		Commands []pam.SessionCommand `json:"commands"`
	}
	httpJSON(t, http.MethodGet, httpSrv.URL+"/api/v1/sessions/"+sessionID+"/commands", audCookie, nil, http.StatusOK, &cmdsOut)
	if len(cmdsOut.Commands) < 4 {
		t.Fatalf("expected at least 4 audited commands, got %+v", cmdsOut.Commands)
	}
	foundEcho := false
	foundRedacted := false
	for _, c := range cmdsOut.Commands {
		if strings.Contains(c.Command, "TopSecretSudoPassword") {
			t.Fatalf("sudo password leaked into session_commands!")
		}
		if c.Command == "echo sliprail-sovereign-ok" {
			foundEcho = true
		}
		if c.Redacted && strings.Contains(c.Command, "REDACTED") {
			foundRedacted = true
		}
	}
	if !foundEcho || !foundRedacted {
		t.Fatalf("expected echo command and redacted password entry in %+v", cmdsOut.Commands)
	}

	// 8. Fetch asciicast v2 recording via API, check SHA-256 verification header & valid v2 format.
	recReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/sessions/"+sessionID+"/recording", nil)
	recReq.AddCookie(audCookie)
	recResp, err := http.DefaultClient.Do(recReq)
	if err != nil {
		t.Fatalf("fetch recording: %v", err)
	}
	defer recResp.Body.Close()
	if recResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for recording, got %d", recResp.StatusCode)
	}
	if recResp.Header.Get("X-Sliprail-Recording-Verified") != "true" {
		t.Fatalf("expected verified recording header, got %q", recResp.Header.Get("X-Sliprail-Recording-Verified"))
	}

	scanner := bufio.NewScanner(recResp.Body)
	if !scanner.Scan() {
		t.Fatalf("recording file is empty")
	}
	var hdr map[string]any
	if err := json.Unmarshal(scanner.Bytes(), &hdr); err != nil || hdr["version"] != float64(2) {
		t.Fatalf("expected asciicast v2 header, got %s", scanner.Text())
	}
	castBody := new(bytes.Buffer)
	for scanner.Scan() {
		castBody.Write(scanner.Bytes())
		castBody.WriteByte('\n')
	}
	if !strings.Contains(castBody.String(), "sliprail-sovereign-ok") || !strings.Contains(castBody.String(), "Emergency change freeze activated") {
		t.Fatalf("recording missing expected session output or kill banner")
	}

	// 9. Test AUTOMATIC EXPIRY on a live SSH session!
	var grant2 struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/requests", opCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 1,
		"reason":           "Test automatic expiry cut-off",
		"ticket_ref":       "CHG-2026-9902",
	}, http.StatusCreated, &grant2)
	httpJSON(t, http.MethodPost, httpSrv.URL+"/api/v1/requests/"+grant2.Request.ID+"/approve", appCookie, nil, http.StatusOK, &grant2)

	// Shorten expiry to 1 second from now in DB before connecting so timer triggers cleanly.
	soon := store.FormatTime(time.Now().UTC().Add(900 * time.Millisecond))
	if _, err := st.DB().Exec(`UPDATE access_requests SET expires_at = ? WHERE id = ?`, soon, grant2.Request.ID); err != nil {
		t.Fatalf("shorten grant expiry: %v", err)
	}

	ws2URL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + grant2.Request.ID
	ws2Ctx, ws2Cancel := context.WithTimeout(ctx, 10*time.Second)
	defer ws2Cancel()
	ws2, _, err := websocket.Dial(ws2Ctx, ws2URL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.Name + "=" + opCookie.Value}},
	})
	if err != nil {
		t.Fatalf("dial second ssh websocket: %v", err)
	}
	defer ws2.CloseNow()

	sawExpiredTerm := false
	for {
		_, raw, rErr := ws2.Read(ws2Ctx)
		if rErr != nil {
			break
		}
		var f wsFrame
		if json.Unmarshal(raw, &f) == nil && f.Type == "terminated" && f.Status == "expired" {
			sawExpiredTerm = true
		}
	}
	if !sawExpiredTerm {
		t.Fatalf("expected live SSH session to receive automatic expiry termination frame")
	}

	// 10. Verify entire tamper-evident audit hash chain remains valid!
	var verOut struct {
		Verification audit.VerificationResult `json:"verification"`
	}
	httpJSON(t, http.MethodGet, httpSrv.URL+"/api/v1/audit/verify", audCookie, nil, http.StatusOK, &verOut)
	if !verOut.Verification.Valid {
		t.Fatalf("expected valid audit chain after E2E run, got %+v", verOut.Verification)
	}
}

func demoSignIn(t *testing.T, baseURL, email string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"email": email})
	resp, err := http.Post(baseURL+"/api/v1/auth/demo", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("demo login %s: %v", email, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo login %s returned %d", email, resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("missing session cookie for %s", email)
	return nil
}

func httpJSON(t *testing.T, method, url string, cookie *http.Cookie, reqBody any, wantStatus int, out any) {
	t.Helper()
	var buf bytes.Buffer
	if reqBody != nil {
		_ = json.NewEncoder(&buf).Encode(reqBody)
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		t.Fatalf("%s %s returned %d (want %d): %s", method, url, resp.StatusCode, wantStatus, b.String())
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode response from %s %s: %v", method, url, err)
		}
	}
}
