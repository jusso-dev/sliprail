package sshproxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func buildPTYPayload(term string, cols, rows uint32) []byte {
	buf := make([]byte, 4+len(term)+8)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(term)))
	copy(buf[4:4+len(term)], term)
	binary.BigEndian.PutUint32(buf[4+len(term):4+len(term)+4], cols)
	binary.BigEndian.PutUint32(buf[4+len(term)+4:4+len(term)+8], rows)
	return buf
}

func TestBastionPTYClampingTermSanitisationAndBannerEscapeStripping(t *testing.T) {
	// 1. Huge uint32 PTY dimensions clamp cleanly; tiny values clamp up to safe minimums.
	term, cols, rows := parsePTYReq(buildPTYPayload("screen.tmux-256color", 0xFFFFFFFF, 99999))
	if term != "screen.tmux-256color" || cols != 400 || rows != 200 {
		t.Fatalf("unexpected clamped PTY: term=%q cols=%d rows=%d", term, cols, rows)
	}
	term, cols, rows = parsePTYReq(buildPTYPayload("vt100", 2, 1))
	if term != "vt100" || cols != 20 || rows != 8 {
		t.Fatalf("unexpected minimum clamped PTY: term=%q cols=%d rows=%d", term, cols, rows)
	}

	// 2. Malicious TERM strings (path traversal, ANSI/OSC injection, whitespace, oversized) fall back to xterm-256color.
	for _, badTerm := range []string{
		"../../etc/passwd",
		"xterm\x1b]0;pwned\x07",
		"xterm;id",
		"xterm 256",
		strings.Repeat("a", 65),
		"",
	} {
		if got := sanitiseTermType(badTerm); got != "xterm-256color" {
			t.Fatalf("expected sanitiseTermType(%q) -> xterm-256color, got %q", badTerm, got)
		}
	}

	// 3. Overflow termLen (e.g. 0xffffffff) must not panic or underflow slice bounds.
	badPayload := []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 80, 0, 0, 0, 24}
	if tType, c, r := parsePTYReq(badPayload); tType != "" || c != 0 || r != 0 {
		t.Fatalf("expected malformed termLen payload rejected, got %q %d %d", tType, c, r)
	}

	// 4. Window-change clamping and zero rejection.
	wcBuf := make([]byte, 8)
	binary.BigEndian.PutUint32(wcBuf[0:4], 10000)
	binary.BigEndian.PutUint32(wcBuf[4:8], 5000)
	if c, r := parseWindowChange(wcBuf); c != 400 || r != 200 {
		t.Fatalf("expected clamped window-change 400x200, got %dx%d", c, r)
	}
	if c, r := parseWindowChange(make([]byte, 8)); c != 0 || r != 0 {
		t.Fatalf("expected 0x0 window-change ignored, got %dx%d", c, r)
	}

	// 5. Banner escape injection stripping protects operator terminals from raw OSC/CSI codes.
	g := &Gateway{
		cfg: &config.Config{
			SessionBanner: "AUTHORISED\x1b]52;c;ZXZpbA==\x07\x1b[31m ONLY\x00\nLine 2",
		},
	}
	rendered := g.formattedSessionBanner("prod\x1b]0;spoof\x07-01", "grant-1")
	if strings.Contains(rendered, "]52;") || strings.Contains(rendered, "]0;spoof") || strings.Contains(rendered, "\x00") {
		t.Fatalf("expected OSC/control sequences stripped from banner, got %q", rendered)
	}
	if !strings.Contains(rendered, "AUTHORISED ONLY\r\nLine 2") || !strings.Contains(rendered, "Target prod-01, request grant-1") {
		t.Fatalf("expected readable banner preserved cleanly, got %q", rendered)
	}
}

func TestSSHGatewayAndBastionTicketFreezeLockedSIEMDegradedAndTicketCap(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "gw-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		BaseURL:           "http://127.0.0.1:8080",
		RecordingsDir:     filepath.Join(dir, "recordings"),
		SSHListenAddr:     "127.0.0.1:22222",
		AuditSinkRequired: false,
		VaultKey:          key,
	}
	auditLog := audit.NewLogger(st, nil)
	cipher, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, cipher, auditLog, nil, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}

	pamSvc := pam.NewService(st, auditLog, false, key)
	cred, err := credBroker.Create(ctx, broker.ActorContext{Email: "carol.admin@acme.demo", Role: "admin", ClientIP: "127.0.0.1"}, broker.CreateInput{
		Name:     "gw-sec-cred",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "ops",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("create cred: %v", err)
	}
	tgt, err := pamSvc.CreateTarget(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", pam.TargetInput{
		Name:         "syd-sec-01",
		Protocol:     pam.ProtocolSSH,
		Hostname:     "127.0.0.1",
		Port:         2222,
		Environment:  pam.EnvProduction,
		EAMTier:      1,
		CredentialID: cred.ID,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Gateway hardening check",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	grant, err := pamSvc.ApproveRequest(ctx, byEmail["bob.approver@acme.demo"], "127.0.0.1", req.ID, "OK")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}

	gw := NewGateway(cfg, auditLog, credBroker, pamSvc, NewSessionRegistry())

	// 1. Emergency freeze returns HTTP 423 Locked on BOTH bastion ticket issuance and WebSocket SSH connect!
	if _, _, err := pamSvc.EnableFreeze(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", "Incident containment", false, false); err != nil {
		t.Fatalf("enable freeze: %v", err)
	}
	mkAuthReq := func(method, targetURL string) *http.Request {
		r := httptest.NewRequest(method, targetURL, nil)
		r.RemoteAddr = "127.0.0.1:45000"
		return r.WithContext(auth.WithUser(r.Context(), byEmail["alice.operator@acme.demo"]))
	}
	rTicket := mkAuthReq(http.MethodPost, "/api/v1/requests/"+grant.ID+"/ssh-bastion-ticket")
	rTicket.SetPathValue("id", grant.ID)
	recTicket := httptest.NewRecorder()
	gw.handleIssueBastionTicket(recTicket, rTicket)
	if recTicket.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked for bastion ticket during freeze, got %d: %s", recTicket.Code, recTicket.Body.String())
	}

	rWS := mkAuthReq(http.MethodGet, "/api/v1/sessions/connect/ssh?grant_id="+grant.ID)
	recWS := httptest.NewRecorder()
	gw.handleSSHWebSocket(recWS, rWS)
	if recWS.Code != http.StatusLocked {
		t.Fatalf("expected 423 Locked for SSH WebSocket during freeze, got %d: %s", recWS.Code, recWS.Body.String())
	}
	if _, err := pamSvc.LiftFreeze(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", "Resolved"); err != nil {
		t.Fatalf("lift freeze: %v", err)
	}

	// 2. Pending bastion ticket pool ceiling enforces HTTP 429 Too Many Requests.
	gw.bastionMu.Lock()
	for i := 0; i < maxPendingBastionTickets; i++ {
		gw.bastionTickets[string(rune('a'+i%26))+time.Duration(i).String()] = &pendingBastionTicket{
			expiresAt: time.Now().UTC().Add(time.Minute),
		}
	}
	gw.bastionMu.Unlock()

	recCap := httptest.NewRecorder()
	gw.handleIssueBastionTicket(recCap, rTicket)
	if recCap.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests when pending bastion ticket pool full, got %d: %s", recCap.Code, recCap.Body.String())
	}
}

func TestBastionHostKeyPersistencePermissionsAndSymlinkRefusal(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bastion.db")

	s1, err := loadOrCreateBastionHostKey(dbPath)
	if err != nil {
		t.Fatalf("create bastion host key: %v", err)
	}
	keyPath := filepath.Join(dir, "bastion_host_ed25519")
	fi, err := os.Stat(keyPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on bastion host key, got err=%v perm=%o", err, fi.Mode().Perm())
	}
	s2, err := loadOrCreateBastionHostKey(dbPath)
	if err != nil {
		t.Fatalf("reload bastion host key: %v", err)
	}
	if ssh.FingerprintSHA256(s1.PublicKey()) != ssh.FingerprintSHA256(s2.PublicKey()) {
		t.Fatalf("expected reloaded bastion host key fingerprint to match")
	}

	// Symlink at bastion_host_ed25519 must be refused!
	symDir := t.TempDir()
	symPath := filepath.Join(symDir, "bastion_host_ed25519")
	if err := os.Symlink(keyPath, symPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := loadOrCreateBastionHostKey(filepath.Join(symDir, "bastion.db")); err == nil {
		t.Fatalf("expected loadOrCreateBastionHostKey to refuse symlinked host key")
	}

	// Oversized host key file (>64 KiB) must be refused cleanly.
	bigDir := t.TempDir()
	bigPath := filepath.Join(bigDir, "bastion_host_ed25519")
	if err := os.WriteFile(bigPath, make([]byte, 70*1024), 0o600); err != nil {
		t.Fatalf("write oversized key: %v", err)
	}
	if _, err := loadOrCreateBastionHostKey(filepath.Join(bigDir, "bastion.db")); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized bastion host key to be refused, got err=%v", err)
	}
}

func TestHostKeyFingerprintMatchesCaseSensitiveBase64Digest(t *testing.T) {
	fp := "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde"
	if !hostKeyFingerprintMatches(fp, fp) {
		t.Fatalf("expected identical fingerprint to match")
	}
	if !hostKeyFingerprintMatches("  sha256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde  ", fp) {
		t.Fatalf("expected lowercase sha256: prefix with exact digest case to match")
	}
	// Flipping the case of a base64 letter MUST NOT match (base64 is case-sensitive!).
	flipped := "SHA256:abCdEfGhIjKlMnOpQrStUvWxYz0123456789+/abcde"
	if hostKeyFingerprintMatches(flipped, fp) {
		t.Fatalf("expected case-flipped base64 SHA-256 digest to be rejected")
	}
	if hostKeyFingerprintMatches("", fp) || hostKeyFingerprintMatches(fp, "") {
		t.Fatalf("expected empty fingerprint inputs to be rejected")
	}
}

func TestTerminationExtensionBannerSanitisationAndWSOriginSchemeGuard(t *testing.T) {
	// 1. Termination and extension banners strip OSC 52 / CSI / NUL escape sequences from operator-supplied fields.
	termBanner := formatTerminationBanner(
		"bob\x1b]0;spoof\x07@acme.demo",
		"Containment\x1b]52;c;ZXZpbA==\x07\x1b[2J\x00 now",
	)
	if strings.Contains(termBanner, "]52;") || strings.Contains(termBanner, "]0;spoof") || strings.Contains(termBanner, "\x1b[2J") || strings.Contains(termBanner, "\x00") {
		t.Fatalf("expected ANSI/OSC escape sequences stripped from termination banner, got %q", termBanner)
	}
	if !strings.Contains(termBanner, "bob@acme.demo ended this session: Containment now") {
		t.Fatalf("expected readable termination text preserved, got %q", termBanner)
	}

	if own := formatTerminationBanner("system:timer", pam.ReasonTimeEnded); !strings.Contains(own, "This session was ended. The approved time ended") || strings.Contains(own, "system:") {
		t.Fatalf("Sliprail itself ended the session, but the text is %q", own)
	}

	extBanner := formatExtensionBanner(
		"2026-12-26T04:00:00Z",
		"approver\x1b[31m@acme.demo",
		"Change window\x1b]52;c;AAAA\x07 extended",
	)
	if strings.Contains(extBanner, "]52;") || strings.Contains(extBanner, "\x1b[31m") {
		t.Fatalf("expected ANSI/OSC escape sequences stripped from extension banner, got %q", extBanner)
	}
	if !strings.Contains(extBanner, "Access extended until 26 Dec 2026 15:00 AEDT by approver@acme.demo (Change window extended)") {
		t.Fatalf("expected readable extension text preserved, got %q", extBanner)
	}

	// 2. HTTPS production mode blocks HTTP downgrade WebSocket Origins while allowing HTTPS Origins.
	prodGW := &Gateway{cfg: &config.Config{BaseURL: "https://pam.acme.local", DemoMode: false}}
	reqDowngrade := httptest.NewRequest(http.MethodGet, "https://pam.acme.local/api/v1/sessions/connect/ssh", nil)
	reqDowngrade.Header.Set("Origin", "http://pam.acme.local")
	if err := prodGW.validateWebSocketOriginScheme(reqDowngrade); err == nil {
		t.Fatalf("expected http Origin rejected when BaseURL is https in production mode")
	}

	reqNull := httptest.NewRequest(http.MethodGet, "https://pam.acme.local/api/v1/sessions/connect/ssh", nil)
	reqNull.Header.Set("Origin", "null")
	if err := prodGW.validateWebSocketOriginScheme(reqNull); err == nil {
		t.Fatalf("expected null Origin rejected on WebSocket upgrade")
	}

	reqHTTPS := httptest.NewRequest(http.MethodGet, "https://pam.acme.local/api/v1/sessions/connect/ssh", nil)
	reqHTTPS.Header.Set("Origin", "https://pam.acme.local")
	if err := prodGW.validateWebSocketOriginScheme(reqHTTPS); err != nil {
		t.Fatalf("expected matching https Origin allowed, got %v", err)
	}

	reqCrossSite := httptest.NewRequest(http.MethodGet, "https://pam.acme.local/api/v1/sessions/connect/ssh", nil)
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCrossSite.Header.Set("Origin", "https://pam.acme.local")
	if err := prodGW.validateWebSocketOriginScheme(reqCrossSite); err == nil {
		t.Fatalf("expected Sec-Fetch-Site: cross-site WebSocket upgrade rejected")
	}

	// 3. X-Forwarded-Proto: https enforces HTTPS Origin even if BaseURL is http in local dev.
	demoGW := &Gateway{cfg: &config.Config{BaseURL: "http://127.0.0.1:8080", DemoMode: true}}
	reqForwarded := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/sessions/connect/ssh", nil)
	reqForwarded.Header.Set("X-Forwarded-Proto", "https")
	reqForwarded.Header.Set("Origin", "http://127.0.0.1:8080")
	if err := demoGW.validateWebSocketOriginScheme(reqForwarded); err == nil {
		t.Fatalf("expected http Origin rejected when X-Forwarded-Proto is https")
	}
	reqDemoHTTP := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/sessions/connect/ssh", nil)
	reqDemoHTTP.Header.Set("Origin", "http://127.0.0.1:8080")
	if err := demoGW.validateWebSocketOriginScheme(reqDemoHTTP); err != nil {
		t.Fatalf("expected http Origin allowed on local non-TLS demo request, got %v", err)
	}
}

func TestBastionNoChannelTimeoutConnCapAndTermSanitisation(t *testing.T) {
	// 1. TERM sanitisation rejects leading dash/dot option-like strings and path traversal.
	for _, bad := range []string{"-evil", ".hidden", "../xterm", "xterm;id", "xterm\n256"} {
		if got := sanitiseTermType(bad); got != "xterm-256color" {
			t.Fatalf("expected sanitiseTermType(%q) fallback to xterm-256color, got %q", bad, got)
		}
	}
	if got := sanitiseTermType("screen-256color"); got != "screen-256color" {
		t.Fatalf("expected valid TERM preserved, got %q", got)
	}

	// 2. Authenticated `ssh -N` client that never opens a "session" channel is closed after bastionChannelTimeout,
	//    and bastionMaxConns drops excess concurrent TCP connections cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "bastion-cap.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1:8080",
		DBPath:        filepath.Join(tmpDir, "bastion-cap.db"),
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}
	auditLog := audit.NewLogger(st, nil)
	c, _ := vault.NewCipher(key)
	gw := NewGateway(cfg, auditLog, broker.NewBroker(st, c, auditLog), pam.NewService(st, auditLog, false, key), NewSessionRegistry())
	gw.bastionMaxConns = 1
	gw.bastionChannelTimeout = 200 * time.Millisecond

	ln, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer ln.Close()

	// Seed a valid one-time bastion ticket directly.
	rawTok := bastionTicketPrefix + "test-nochannel-tok"
	gw.bastionMu.Lock()
	gw.bastionTickets[hashBastionToken(rawTok)] = &pendingBastionTicket{
		tokenHash:  hashBastionToken(rawTok),
		grantID:    "grant-1",
		user:       &auth.User{ID: "u-1", Email: "alice@acme.demo", Role: auth.RoleOperator},
		targetID:   "t-1",
		targetName: "syd-01",
		expiresAt:  time.Now().UTC().Add(time.Minute),
	}
	gw.bastionMu.Unlock()

	client1, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            rawTok,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial bastion with valid ticket: %v", err)
	}
	defer client1.Close()

	// While slot 1/1 is occupied, a second raw TCP connection is immediately closed by the connection cap.
	c2, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 32)
		n, rErr := c2.Read(buf)
		_ = c2.Close()
		if rErr == nil || n > 0 {
			t.Fatalf("expected 2nd connection rejected by bastionMaxConns=1, got n=%d err=%v", n, rErr)
		}
	}

	// Client 1 never opens a "session" channel (`ssh -N`): server must close it within bastionChannelTimeout.
	waitDone := make(chan error, 1)
	go func() { waitDone <- client1.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected `ssh -N` idle authenticated bastion client to be disconnected by bastionChannelTimeout")
	}
}
