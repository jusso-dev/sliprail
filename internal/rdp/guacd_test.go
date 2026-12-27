package rdp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestGuacamoleInstructionEncodingAndDecoding(t *testing.T) {
	wire := rdp.EncodeGuacInstruction("connect", "syd-dc01", "pass-✓")
	if wire != "7.connect,8.syd-dc01,6.pass-✓;" {
		t.Fatalf("unexpected Guacamole wire encoding: %q", wire)
	}
	elems, err := rdp.ReadGuacInstruction(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatalf("read instruction: %v", err)
	}
	if len(elems) != 3 || elems[0] != "connect" || elems[1] != "syd-dc01" || elems[2] != "pass-✓" {
		t.Fatalf("unexpected decoded instruction: %#v", elems)
	}
}

func TestGuacdWebSocketBridgeHandshakeKillSwitchAndInternalRedeemE2E(t *testing.T) {
	ctx := context.Background()

	// Start a real TCP mock guacd daemon that verifies the Guacamole handshake and captured RDP params.
	guacLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock guacd: %v", err)
	}
	defer guacLn.Close()

	var (
		capturedMu     sync.Mutex
		capturedParams map[string]string
		sawDisconnect  bool
	)

	go func() {
		conn, aErr := guacLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)

		// 1. Expect select,rdp
		sel, err := rdp.ReadGuacInstruction(reader)
		if err != nil || len(sel) != 2 || sel[0] != "select" || sel[1] != "rdp" {
			return
		}

		// 2. Send args
		argNames := []string{"VERSION_1_5_0", "hostname", "port", "username", "password", "domain", "security", "disable-copy", "recording-path", "recording-name"}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, argNames...)...))

		// 3. Read capabilities + connect
		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 && instr[0] == "connect" {
				m := make(map[string]string)
				for i, name := range argNames {
					if i+1 < len(instr) {
						m[name] = instr[i+1]
					}
				}
				capturedMu.Lock()
				capturedParams = m
				capturedMu.Unlock()
				startRecording(argNames, instr)
				break
			}
		}

		// 4. Reply ready + simulated display frame
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$guac-syd-001"))
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("sync", "1000"))

		// 5. Read browser frames until disconnect or socket close.
		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 && instr[0] == "disconnect" {
				capturedMu.Lock()
				sawDisconnect = true
				capturedMu.Unlock()
				return
			}
		}
	}()

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "guacd.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:          "http://127.0.0.1",
		RecordingsDir:    filepath.Join(tmpDir, "recordings"),
		AuthMode:         config.AuthModeLocal,
		DemoMode:         true,
		SessionTTL:       time.Hour,
		GuacdAddr:        guacLn.Addr().String(),
		RDPGatewaySecret: "internal-syd-gateway-secret",
		VaultKey:         key,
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
		"name":     "guac-dc01-cred",
		"provider": "local",
		"kind":     "rdp_password",
		"username": "dcadmin",
		"domain":   "ACME",
		"password": "VaultedGuacPassword!2026",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	doReq(http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":          "win-syd-dc01",
		"protocol":      "rdp",
		"hostname":      "10.50.0.10",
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
		"reason":           "Verify AD certificate services",
		"ticket_ref":       "CHG-2026-5001",
	}, http.StatusCreated, &grantOut)
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/approve", appCk, nil, http.StatusOK, &grantOut)

	// 1. Connect via live Guacamole WebSocket bridge!
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/rdp?grant_id=" + grantOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{"guacamole"},
		HTTPHeader:   http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial rdp guacd websocket: %v", err)
	}
	defer wsConn.CloseNow()

	var sessionID string
	sawSync := false
	for i := 0; i < 4 && (!sawSync || sessionID == ""); i++ {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read ws guac frame: %v", rErr)
		}
		elems, _ := rdp.ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if len(elems) >= 2 && elems[0] == "sliprail_session" {
			sessionID = elems[1]
		}
		if len(elems) >= 2 && elems[0] == "sync" {
			sawSync = true
		}
	}
	if sessionID == "" || !sawSync {
		t.Fatalf("expected sliprail_session and sync frames from guacd bridge (session=%q, sync=%v)", sessionID, sawSync)
	}

	// Verify vaulted credentials and Tier 0 clipboard lockdown were injected strictly server-side!
	capturedMu.Lock()
	params := capturedParams
	capturedMu.Unlock()
	if params["username"] != "dcadmin" || params["domain"] != "ACME" || params["password"] != "VaultedGuacPassword!2026" || params["disable-copy"] != "true" {
		t.Fatalf("unexpected server-side injected guacd connect params: %+v", params)
	}

	// 2. Kill the live RDP session via Kill Switch and verify immediate teardown!
	doReq(http.MethodPost, "/api/v1/sessions/"+sessionID+"/kill", appCk, map[string]any{
		"reason": "Kill switch test on live RDP bridge",
	}, http.StatusOK, nil)

	// Drain until WebSocket closes.
	for {
		_, _, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
	}

	// Give mock guacd a moment to observe disconnect frame.
	time.Sleep(100 * time.Millisecond)
	capturedMu.Lock()
	disc := sawDisconnect
	capturedMu.Unlock()
	if !disc {
		t.Fatalf("expected guacd upstream to receive Guacamole disconnect instruction on kill switch")
	}

	// 3. Test internal HTTP redemption endpoint authentication + one-time use.
	var ticketOut struct {
		Ticket rdp.LaunchTicket `json:"ticket"`
	}
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/rdp-ticket", opCk, nil, http.StatusOK, &ticketOut)

	// Wrong gateway secret -> 401.
	badBody, _ := json.Marshal(map[string]string{"launch_token": ticketOut.Ticket.LaunchToken})
	badReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/rdp/internal/redeem", bytes.NewReader(badBody))
	badReq.Header.Set("X-Sliprail-Gateway-Secret", "wrong-secret")
	badResp, _ := http.DefaultClient.Do(badReq)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong gateway secret, got %d", badResp.StatusCode)
	}

	// Correct gateway secret -> 200 with brokered creds.
	okReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/rdp/internal/redeem", bytes.NewReader(badBody))
	okReq.Header.Set("X-Sliprail-Gateway-Secret", "internal-syd-gateway-secret")
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid gateway redemption, got err=%v status=%d", err, okResp.StatusCode)
	}
	var redeemed struct {
		Connection rdp.BrokeredConnection `json:"connection"`
	}
	_ = json.NewDecoder(okResp.Body).Decode(&redeemed)
	okResp.Body.Close()
	if redeemed.Connection.Password != "VaultedGuacPassword!2026" {
		t.Fatalf("unexpected redeemed password")
	}

	// Replay attempt -> 409 Conflict.
	repReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/api/v1/rdp/internal/redeem", bytes.NewReader(badBody))
	repReq.Header.Set("X-Sliprail-Gateway-Secret", "internal-syd-gateway-secret")
	repResp, _ := http.DefaultClient.Do(repReq)
	repResp.Body.Close()
	if repResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on replay redemption, got %d", repResp.StatusCode)
	}

	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("expected valid audit chain after RDP E2E, got %+v", ver)
	}
}

func TestTier0RDPBidirectionalClipboardFileLockdownAndExtendSync(t *testing.T) {
	ctx := context.Background()

	// 1. Verify ReadGuacInstruction bounds enforcement.
	if _, err := rdp.ReadGuacInstruction(bufio.NewReader(strings.NewReader("99999999.a;"))); err == nil {
		t.Fatalf("expected oversized element length rejected")
	}
	if _, err := rdp.ReadGuacInstruction(bufio.NewReader(strings.NewReader("abc.foo;"))); err == nil {
		t.Fatalf("expected non-digit length prefix rejected")
	}

	guacLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock guacd: %v", err)
	}
	defer guacLn.Close()

	var (
		mu          sync.Mutex
		upstreamOps []string
	)
	go func() {
		conn, aErr := guacLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(reader) // select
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
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$guac-t0-lockdown"))
		// Attempt outbound Tier 0 clipboard + file transfer from compromised host -> must be stripped before reaching browser!
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("clipboard", "1", "text/plain"))
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("file", "2", "application/octet-stream", "ntds.dit"))
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("sync", "2000"))

		for {
			instr, rErr := rdp.ReadGuacInstruction(reader)
			if rErr != nil {
				return
			}
			if len(instr) > 0 {
				mu.Lock()
				upstreamOps = append(upstreamOps, instr[0])
				mu.Unlock()
				if instr[0] == "disconnect" {
					return
				}
			}
		}
	}()

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "guacd-t0.db"))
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
		GuacdAddr:     guacLn.Addr().String(),
		VaultKey:      key,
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
		t.Fatalf("missing cookie for %s", email)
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
		"name": "t0-rdp-cred", "provider": "local", "kind": "rdp_password", "username": "dcadmin", "password": "VaultedPassword!2026",
	}, http.StatusCreated, &credOut)
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	doReq(http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name": "win-t0-lockdown", "protocol": "rdp", "hostname": "10.50.0.20", "port": 3389,
		"environment": "production", "eam_tier": 0, "credential_id": credOut.Credential.ID,
	}, http.StatusCreated, &tgtOut)
	var grantOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id": tgtOut.Target.ID, "duration_minutes": 15, "reason": "Verify Tier 0 RDP lockdown", "ticket_ref": "CHG-2026-5002",
	}, http.StatusCreated, &grantOut)
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/approve", appCk, nil, http.StatusOK, &grantOut)

	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/rdp?grant_id=" + grantOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{"guacamole"},
		HTTPHeader:   http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer wsConn.CloseNow()

	// Read frames up to sync: outbound clipboard & file MUST have been stripped!
	for {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read ws: %v", rErr)
		}
		elems, _ := rdp.ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if len(elems) > 0 && (elems[0] == "clipboard" || elems[0] == "file") {
			t.Fatalf("outbound Tier 0 %q instruction leaked to browser!", elems[0])
		}
		if len(elems) > 0 && elems[0] == "sync" {
			break
		}
	}

	// Send obfuscated inbound Tier 0 clipboard (leading zero + whitespace after ';') + file + valid key frame!
	_ = wsConn.Write(wsCtx, websocket.MessageText, []byte("3.nop; 09.clipboard,1.0,10.text/plain;4.file,1.1,10.text/plain,4.x.sh;3.key,2.65,1.1;"))

	// Extend the live grant and verify the browser receives sliprail_extended in real time!
	doReq(http.MethodPost, "/api/v1/requests/"+grantOut.Request.ID+"/extend", appCk, map[string]any{
		"add_minutes": 10,
		"note":        "Need extra 10 minutes for verification",
	}, http.StatusOK, nil)

	sawExtended := false
	for i := 0; i < 4 && !sawExtended; i++ {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			t.Fatalf("read extend ws frame: %v", rErr)
		}
		elems, _ := rdp.ReadGuacInstruction(bufio.NewReader(bytes.NewReader(data)))
		if len(elems) >= 2 && elems[0] == "sliprail_extended" && elems[1] != "" {
			sawExtended = true
		}
	}
	if !sawExtended {
		t.Fatalf("expected browser WebSocket to receive sliprail_extended instruction")
	}

	_ = wsConn.Write(wsCtx, websocket.MessageText, []byte(rdp.EncodeGuacInstruction("disconnect")))
	_ = wsConn.Close(websocket.StatusNormalClosure, "done")
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	ops := append([]string(nil), upstreamOps...)
	mu.Unlock()
	sawKey := false
	for _, op := range ops {
		if op == "clipboard" || op == "file" || op == "pipe" {
			t.Fatalf("inbound Tier 0 %q instruction bypassed gateway lockdown! ops=%v", op, ops)
		}
		if op == "key" {
			sawKey = true
		}
	}
	if !sawKey {
		t.Fatalf("expected valid key instruction bundled alongside blocked clipboard frame to pass, ops=%v", ops)
	}

	clipEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.rdp_clipboard_blocked"}, false)
	if err != nil || len(clipEvents) == 0 {
		t.Fatalf("expected session.rdp_clipboard_blocked audit event, got %d (err=%v)", len(clipEvents), err)
	}

	// Verify Sec-Fetch-Site: cross-site WebSocket upgrade is rejected before upgrading (403).
	csReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/sessions/connect/rdp?grant_id="+grantOut.Request.ID, nil)
	csReq.AddCookie(opCk)
	csReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csResp, err := http.DefaultClient.Do(csReq)
	if err != nil {
		t.Fatalf("cross-site rdp ws check: %v", err)
	}
	_ = csResp.Body.Close()
	if csResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site RDP WebSocket request, got %d", csResp.StatusCode)
	}

	// Verify ReadGuacInstruction enforces total instruction rune cap (2 MiB across elements).
	bigElem := strings.Repeat("a", 900_000)
	oversizeFrame := rdp.EncodeGuacInstruction("blob", bigElem, bigElem, bigElem)
	if _, err := rdp.ReadGuacInstruction(bufio.NewReader(strings.NewReader(oversizeFrame))); err == nil || !strings.Contains(err.Error(), "exceeded maximum") {
		t.Fatalf("expected ReadGuacInstruction to reject >2 MiB multi-element instruction, got %v", err)
	}
}
