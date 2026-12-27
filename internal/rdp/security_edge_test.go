package rdp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestReadGuacInstructionAdversarialInputs(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"oversized_length", "999999999.a;"},
		{"runaway_digits_no_dot", strings.Repeat("9", 64) + ".a;"},
		{"negative_length", "-5.hello;"},
		{"empty_length", ".hello;"},
		{"non_digit_prefix", "1a.x;"},
		{"unexpected_delimiter", "3.foo:3.bar;"},
		{"truncated_payload", "10.short;"},
		{"excessive_elements", strings.Repeat("1.a,", 260) + "1.z;"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := rdp.ReadGuacInstruction(bufio.NewReader(strings.NewReader(tc.raw))); err == nil {
				t.Fatalf("expected ReadGuacInstruction to reject adversarial input %q", tc.name)
			}
		})
	}
}

func TestNativeBrokerDescriptorSanitisesCRLFInjection(t *testing.T) {
	adapter := &rdp.NativeBrokerAdapter{GatewayHost: "pam.acme.au\r\nredirectdrives:i:1"}
	desc := adapter.BuildDescriptor(rdp.LaunchTicket{
		TargetHostname: "dc01.internal\r\nredirectclipboard:i:1",
		TargetPort:     3389,
		GatewayHost:    "pam.acme.au\nallow font smoothing:i:1",
		LaunchToken:    "slp_rdp_tok\r\nredirectdrives:i:1",
	})
	if strings.Contains(desc, "\nredirectdrives:i:1") || strings.Contains(desc, "\nredirectclipboard:i:1") {
		t.Fatalf("CRLF injection created rogue RDP descriptor directive:\n%s", desc)
	}
	if !strings.Contains(desc, "redirectclipboard:i:0\r\n") || !strings.Contains(desc, "redirectdrives:i:0\r\n") {
		t.Fatalf("expected locked-down clipboard/drive directives in descriptor:\n%s", desc)
	}
}

func TestGuacdRecordingSHA256SealingTier0ClipboardDropAndErrorMapping(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	recDir := filepath.Join(tmpDir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	guacLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock guacd: %v", err)
	}
	defer guacLn.Close()

	var (
		mu             sync.Mutex
		sawClipboard   bool
		sawMouse       bool
		recordingBytes = []byte("4.size,1.0,4.1280,3.800;4.sync,4.1000;")
	)

	go func() {
		conn, aErr := guacLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(reader) // select,rdp
		argNames := []string{"VERSION_1_5_0", "hostname", "port", "username", "password", "disable-copy", "disable-paste", "disable-download", "disable-upload", "recording-path", "recording-name"}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, argNames...)...))

		var recName string
		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 && instr[0] == "connect" {
				for i, name := range argNames {
					if name == "recording-name" && i+1 < len(instr) {
						recName = instr[i+1]
					}
				}
				break
			}
		}

		// Simulate guacd writing an onshore .guac recording file.
		if recName != "" {
			_ = os.WriteFile(filepath.Join(recDir, recName), recordingBytes, 0o600)
		}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$guac-seal-01"))
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("sync", "1000"))

		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 {
				mu.Lock()
				if instr[0] == "clipboard" {
					sawClipboard = true
				}
				if instr[0] == "mouse" {
					sawMouse = true
				}
				mu.Unlock()
			}
		}
	}()

	st, err := store.Open(filepath.Join(tmpDir, "rdp-edge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		RecordingsDir: recDir,
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		GuacdAddr:     guacLn.Addr().String(),
		VaultKey:      key,

		RDPGatewaySecret: "test-gateway-secret",
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	reg := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(reg)
	rdpSvc := rdp.NewService(cfg, auditLog, br, pamSvc, reg, nil)
	httpSrv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, rdpSvc.RegisterRoutes))
	defer httpSrv.Close()

	login := func(email string) *http.Cookie {
		b, _ := json.Marshal(map[string]string{"email": email})
		resp, err := http.Post(httpSrv.URL+"/api/v1/auth/demo", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("login %s: %v", email, err)
		}
		defer resp.Body.Close()
		for _, ck := range resp.Cookies() {
			if ck.Name == auth.SessionCookieName {
				return ck
			}
		}
		t.Fatalf("missing session cookie")
		return nil
	}
	doReq := func(method, path string, ck *http.Cookie, body any, want int, out any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, httpSrv.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if ck != nil {
			req.AddCookie(ck)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s got %d want %d: %s", method, path, resp.StatusCode, want, string(raw))
		}
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
	}

	adminCk := login("carol.admin@acme.demo")
	opCk := login("alice.operator@acme.demo")
	appCk := login("bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	doReq(http.MethodPost, "/api/v1/credentials", adminCk, map[string]any{
		"name":     "edge-rdp-cred",
		"provider": "local",
		"kind":     "rdp_password",
		"username": "dcadmin",
		"password": "EdgeSecret!2026",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	doReq(http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":          "win-tier0-edge",
		"protocol":      "rdp",
		"hostname":      "10.50.0.20",
		"port":          3389,
		"environment":   "production",
		"eam_tier":      0,
		"credential_id": credOut.Credential.ID,
	}, http.StatusCreated, &tgtOut)

	var grantOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Verify Tier 0 RDP clipboard drop and recording sealing",
		"ticket_ref":       "CHG-2026-8801",
	}, http.StatusCreated, &grantOut)
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/approve", appCk, nil, http.StatusOK, &grantOut)

	// 1. Connect via WebSocket, send both a forbidden clipboard frame and a permitted mouse frame, then close cleanly.
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/rdp?grant_id=" + grantOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{"guacamole"},
		HTTPHeader:   http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial rdp ws: %v", err)
	}

	var sessionID string
	for i := 0; i < 4 && sessionID == ""; i++ {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read ws frame: %v", rErr)
		}
		elems, _ := rdp.ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if len(elems) >= 2 && elems[0] == "sliprail_session" {
			sessionID = elems[1]
		}
	}
	if sessionID == "" {
		t.Fatalf("missing sliprail_session frame")
	}

	// Clipboard instruction MUST be dropped at the gateway on Tier 0; mouse MUST pass through.
	_ = wsConn.Write(wsCtx, websocket.MessageText, []byte(rdp.EncodeGuacInstruction("clipboard", "1", "text/plain")))
	_ = wsConn.Write(wsCtx, websocket.MessageText, []byte(rdp.EncodeGuacInstruction("mouse", "100", "200", "0")))
	time.Sleep(150 * time.Millisecond)
	_ = wsConn.Close(websocket.StatusNormalClosure, "operator finished")

	// Wait briefly for FinalizeSession to seal the .guac SHA-256 digest.
	var ses pam.PAMSession
	for i := 0; i < 400; i++ { // guacd can write on for a while, so Sliprail waits until the file stays the same
		ses, err = pamSvc.GetSession(ctx, sessionID)
		if err == nil && ses.Status != pam.SessionActive {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	gotClip, gotMouse := sawClipboard, sawMouse
	mu.Unlock()
	if gotClip {
		t.Fatalf("Tier 0 RDP clipboard instruction bypassed gateway filter!")
	}
	if !gotMouse {
		t.Fatalf("permitted mouse instruction did not reach guacd upstream")
	}

	wantSum := sha256.Sum256(recordingBytes)
	wantHex := hex.EncodeToString(wantSum[:])
	if !ses.HasRecording || ses.RecordingSHA256 != wantHex || ses.RecordingBytes != int64(len(recordingBytes)) {
		t.Fatalf("expected sealed .guac SHA-256 digest %s (%d bytes), got %+v", wantHex, len(recordingBytes), ses)
	}

	// guacd writes its recording without encryption. Sliprail encrypts it at the end of the session.
	for deadline := time.Now().Add(5 * time.Second); ses.RecordingKey == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ses, err = pamSvc.GetSession(ctx, sessionID); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(recDir, "*"))
	if err != nil || len(files) != 1 || files[0] != ses.RecordingPath {
		t.Fatalf("expected only the encrypted recording %s, got %v (%v)", ses.RecordingPath, files, err)
	}
	if raw, err := os.ReadFile(ses.RecordingPath); err != nil || bytes.Contains(raw, recordingBytes) {
		t.Fatalf("the recording is not encrypted: %v", err)
	}
	recording, err := pamSvc.OpenRecording(ses)
	if err != nil {
		t.Fatal(err)
	}
	defer recording.Close()
	if text, err := io.ReadAll(recording); err != nil || !bytes.Equal(text, recordingBytes) {
		t.Fatalf("the recording has changed: %v\n%q", err, text)
	}

	// Verify both session.rdp_clipboard_blocked and session.recording_sealed events were audited!
	clipEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.rdp_clipboard_blocked", Limit: 10}, false)
	if len(clipEvents) != 1 {
		t.Fatalf("expected 1 session.rdp_clipboard_blocked audit event, got %d", len(clipEvents))
	}
	sealEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.recording_sealed", Limit: 10}, false)
	if len(sealEvents) != 1 {
		t.Fatalf("expected 1 session.recording_sealed audit event, got %d", len(sealEvents))
	}

	// 2. Verify scheduled future RDP request returns 403 Forbidden and system freeze returns 423 Locked!
	futureStart := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	var schedReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Future scheduled maintenance RDP access",
		"ticket_ref":       "CHG-2026-8802",
		"starts_at":        futureStart,
	}, http.StatusCreated, &schedReq)
	doReq(http.MethodPost, "/api/v1/requests/"+schedReq.Request.ID+"/approve", appCk, nil, http.StatusOK, &schedReq)
	doReq(http.MethodPost, "/api/v1/requests/"+schedReq.Request.ID+"/rdp-ticket", opCk, nil, http.StatusForbidden, nil)

	// 3. Mint an RDP launch ticket BEFORE enabling freeze, then verify:
	//    (a) RedeemTicket refuses to release vaulted credentials while frozen, and
	//    (b) registry.KillAll + WaitIdle drains pending RDP tickets cleanly without hanging!
	var ticketOut struct {
		Ticket rdp.LaunchTicket `json:"ticket"`
	}
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/rdp-ticket", opCk, nil, http.StatusOK, &ticketOut)

	doReq(http.MethodPost, "/api/v1/system/freeze", adminCk, map[string]string{"reason": "RDP freeze HTTP status test"}, http.StatusOK, nil)
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/rdp-ticket", opCk, nil, http.StatusLocked, nil)
	// WebSocket RDP connect must also return 423 Locked during global emergency freeze.
	doReq(http.MethodGet, "/api/v1/sessions/connect/rdp?grant_id="+grantOut.Request.ID, opCk, nil, http.StatusLocked, nil)

	if _, redeemErr := rdpSvc.RedeemTicket(ctx, ticketOut.Ticket.LaunchToken); redeemErr == nil || !strings.Contains(redeemErr.Error(), "frozen") {
		t.Fatalf("expected RedeemTicket to refuse credential release under global freeze, got %v", redeemErr)
	}
	if killed := reg.KillAll("system:shutdown", "graceful shutdown test"); killed < 1 {
		t.Fatalf("expected KillAll to terminate pending RDP ticket, got %d", killed)
	}
	if !reg.WaitIdle(500 * time.Millisecond) {
		t.Fatalf("expected registry.WaitIdle to drain immediately after RDP ticket kill")
	}

	// 4. Unfreeze and verify HTTPS Origin scheme downgrade is refused with 403 Forbidden before dialing guacd.
	doReq(http.MethodPost, "/api/v1/system/unfreeze", adminCk, map[string]string{"reason": "Freeze test complete"}, http.StatusOK, nil)
	downgradeReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/sessions/connect/rdp?grant_id="+grantOut.Request.ID, nil)
	downgradeReq.AddCookie(opCk)
	downgradeReq.Header.Set("X-Forwarded-Proto", "https")
	downgradeReq.Header.Set("Origin", "http://127.0.0.1")
	downgradeResp, err := http.DefaultClient.Do(downgradeReq)
	if err != nil {
		t.Fatalf("rdp ws downgrade request: %v", err)
	}
	downgradeResp.Body.Close()
	if downgradeResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for HTTP Origin downgrade on RDP WebSocket, got %d", downgradeResp.StatusCode)
	}
}

func TestGuacdRDPIdleTimeoutIgnoresSyncHeartbeats(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	guacLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock guacd: %v", err)
	}
	defer guacLn.Close()

	go func() {
		conn, aErr := guacLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(reader) // select,rdp
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, guacdArgs...)...))
		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 && instr[0] == "connect" {
				startRecording(guacdArgs, instr)
				break
			}
		}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$guac-idle-01"))
		for {
			if _, rErr := rdp.ReadGuacInstruction(reader); rErr != nil {
				return
			}
		}
	}()

	st, err := store.Open(filepath.Join(tmpDir, "rdp-idle.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:        "http://127.0.0.1",
		RecordingsDir:  filepath.Join(tmpDir, "recordings"),
		AuthMode:       config.AuthModeLocal,
		DemoMode:       true,
		SessionTTL:     time.Hour,
		SSHIdleTimeout: 300 * time.Millisecond,
		GuacdAddr:      guacLn.Addr().String(),
		VaultKey:       key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	reg := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(reg)
	rdpSvc := rdp.NewService(cfg, auditLog, br, pamSvc, reg, nil)
	httpSrv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, rdpSvc.RegisterRoutes))
	defer httpSrv.Close()

	login := func(email string) *http.Cookie {
		b, _ := json.Marshal(map[string]string{"email": email})
		resp, err := http.Post(httpSrv.URL+"/api/v1/auth/demo", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("login %s: %v", email, err)
		}
		defer resp.Body.Close()
		for _, ck := range resp.Cookies() {
			if ck.Name == auth.SessionCookieName {
				return ck
			}
		}
		t.Fatalf("missing cookie")
		return nil
	}
	doReq := func(method, path string, ck *http.Cookie, body any, want int, out any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, httpSrv.URL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ck)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s got %d want %d: %s", method, path, resp.StatusCode, want, string(raw))
		}
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
	}

	adminCk := login("carol.admin@acme.demo")
	opCk := login("alice.operator@acme.demo")
	appCk := login("bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	doReq(http.MethodPost, "/api/v1/credentials", adminCk, map[string]any{
		"name":     "idle-rdp-cred",
		"provider": "local",
		"kind":     "rdp_password",
		"username": "ops",
		"password": "IdleSecret!2026",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	doReq(http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":          "win-idle-test",
		"protocol":      "rdp",
		"hostname":      "10.50.0.21",
		"port":          3389,
		"environment":   "staging",
		"eam_tier":      1,
		"credential_id": credOut.Credential.ID,
	}, http.StatusCreated, &tgtOut)

	var grantOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Verify ISM-0428 RDP idle session timeout ignores sync heartbeats",
	}, http.StatusCreated, &grantOut)
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/approve", appCk, nil, http.StatusOK, &grantOut)

	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/rdp?grant_id=" + grantOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{"guacamole"},
		HTTPHeader:   http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial rdp ws: %v", err)
	}
	defer wsConn.CloseNow()

	var sessionID string
	for i := 0; i < 4 && sessionID == ""; i++ {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read ws frame: %v", rErr)
		}
		elems, _ := rdp.ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if len(elems) >= 2 && elems[0] == "sliprail_session" {
			sessionID = elems[1]
		}
	}
	if sessionID == "" {
		t.Fatalf("missing sliprail_session frame")
	}

	// Send passive Guacamole sync/nop frames every 60ms: these MUST NOT defeat ISM-0428 idle timeout!
	doneWriting := make(chan struct{})
	go func() {
		defer close(doneWriting)
		for i := 0; i < 15; i++ {
			if err := wsConn.Write(wsCtx, websocket.MessageText, []byte(rdp.EncodeGuacInstruction("sync", "1000")+rdp.EncodeGuacInstruction("nop"))); err != nil {
				return
			}
			time.Sleep(60 * time.Millisecond)
		}
	}()

	var ses pam.PAMSession
	for i := 0; i < 60; i++ {
		ses, err = pamSvc.GetSession(ctx, sessionID)
		if err == nil && ses.Status != pam.SessionActive {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	<-doneWriting

	if ses.Status != pam.SessionExpired || ses.TerminatedBy != "system:idle-timeout" {
		t.Fatalf("expected RDP session to expire via system:idle-timeout despite sync/nop frames, got %+v", ses)
	}
	idleEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.idle_timeout", SessionID: sessionID, Limit: 5}, false)
	if err != nil || len(idleEvents) != 1 {
		t.Fatalf("expected 1 session.idle_timeout audit event for RDP session, got %d (err=%v)", len(idleEvents), err)
	}
}
