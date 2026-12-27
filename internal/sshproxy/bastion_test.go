package sshproxy_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

func TestNativeSSHBastionProxyRecordingRedactionReplayAndKillSwitch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start real upstream SSH-2 demo server.
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-bastion-e2e",
		AllowedUser:     "opsadmin",
		AllowedPassword: "bastion-secret-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "bastion.db")
	st, err := store.Open(dbPath)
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
		DBPath:            dbPath,
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		MaxRecordingBytes: 1024 * 1024,
		SSHListenAddr:     "127.0.0.1:0",
		VaultKey:          key,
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

	bastionLn, bastionFP, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start native SSH bastion: %v", err)
	}
	defer bastionLn.Close()
	if !strings.HasPrefix(bastionFP, "SHA256:") {
		t.Fatalf("expected SHA256 bastion host fingerprint, got %q", bastionFP)
	}

	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "bastion-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "bastion-secret-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-bastion-e2e",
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
		"reason":           "Native SSH bastion E2E test",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "Approved"}, http.StatusOK, nil)

	// 2. Mint a single-use native SSH bastion ticket via REST API.
	var ticketOut struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusCreated, &ticketOut)
	if !strings.HasPrefix(ticketOut.Ticket.Token, "bstr_") || !strings.Contains(ticketOut.Ticket.SSHCommand, ticketOut.Ticket.Token) {
		t.Fatalf("unexpected bastion ticket: %+v", ticketOut.Ticket)
	}
	if ticketOut.Ticket.HostFingerprint != bastionFP {
		t.Fatalf("expected ticket host fingerprint %q, got %q", bastionFP, ticketOut.Ticket.HostFingerprint)
	}

	// 3. Dial Sliprail's native SSH bastion directly with a standard Go ssh.Client (NO password, single-use username ticket!).
	client, err := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
		User:            ticketOut.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial native SSH bastion: %v", err)
	}
	defer client.Close()

	// 4. Attempting to REPLAY the exact same single-use ticket must be rejected!
	if replayClient, replayErr := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
		User:            ticketOut.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); replayErr == nil {
		replayClient.Close()
		t.Fatalf("SECURITY FAILURE: single-use bastion ticket replay was permitted!")
	}

	// 5. Open an interactive PTY shell over the native SSH bastion, run commands + sudo redaction, then kill via API!
	ses, err := client.NewSession()
	if err != nil {
		t.Fatalf("new bastion ssh session: %v", err)
	}
	defer ses.Close()

	if err := ses.RequestPty("xterm-256color", 30, 100, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		t.Fatalf("request pty: %v", err)
	}
	stdin, err := ses.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := ses.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := ses.Shell(); err != nil {
		t.Fatalf("start shell: %v", err)
	}

	var (
		outMu  sync.Mutex
		outBuf bytes.Buffer
	)
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 2048)
		for {
			n, rErr := stdout.Read(buf)
			if n > 0 {
				outMu.Lock()
				outBuf.Write(buf[:n])
				outMu.Unlock()
			}
			if rErr != nil {
				return
			}
		}
	}()

	waitFor := func(substr string) {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			outMu.Lock()
			snap := outBuf.String()
			outMu.Unlock()
			if strings.Contains(snap, substr) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		outMu.Lock()
		snap := outBuf.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting for %q in native SSH output:\n%s", substr, snap)
	}

	waitFor("opsadmin@syd-bastion-e2e:~$")
	_, _ = io.WriteString(stdin, "whoami\r")
	waitFor("opsadmin\r\n")
	_, _ = io.WriteString(stdin, "sudo id\r")
	waitFor("[sudo] password for opsadmin:")
	_, _ = io.WriteString(stdin, "TopSecretNativeSudo!2026\r")
	waitFor("sudo: id: not available")

	// Find active session ID via API and trigger the Approver Kill Switch!
	var sesList struct {
		Sessions []pam.PAMSession `json:"sessions"`
	}
	httpJSON(t, http.MethodGet, srv.URL+"/api/v1/sessions?status=active", appCookie, nil, http.StatusOK, &sesList)
	if len(sesList.Sessions) != 1 {
		t.Fatalf("expected 1 active native SSH session, got %+v", sesList.Sessions)
	}
	activeID := sesList.Sessions[0].ID

	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/"+activeID+"/kill", appCookie, map[string]string{
		"reason": "Native SSH kill-switch E2E test",
	}, http.StatusOK, nil)

	select {
	case <-outDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("native SSH stream did not close after kill switch")
	}
	if !registry.WaitIdle(5 * time.Second) {
		t.Fatalf("registry did not drain native SSH session")
	}

	// 6. Verify recording SHA-256 integrity, audited commands, AND zero sudo password leakage!
	finalSes, err := pamSvc.GetSession(ctx, activeID)
	if err != nil {
		t.Fatalf("get final session: %v", err)
	}
	if finalSes.Status != pam.SessionKilled {
		t.Fatalf("expected killed status, got %s", finalSes.Status)
	}
	_, ok, err := readBack(pamSvc, activeID)
	if err != nil || !ok {
		t.Fatalf("expected valid SHA-256 recording for native SSH session, ok=%v err=%v", ok, err)
	}

	cmds, err := pamSvc.ListSessionCommands(ctx, activeID)
	if err != nil {
		t.Fatalf("list commands: %v", err)
	}
	foundWhoami, foundRedacted := false, false
	for _, c := range cmds {
		if strings.Contains(c.Command, "TopSecretNativeSudo") {
			t.Fatalf("SECURITY FAILURE: sudo password leaked into native SSH command log!")
		}
		if c.Command == "whoami" {
			foundWhoami = true
		}
		if c.Redacted {
			foundRedacted = true
		}
	}
	if !foundWhoami || !foundRedacted {
		t.Fatalf("expected whoami + redacted sudo input in native SSH commands, got %+v", cmds)
	}

	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid: %v %+v", err, ver)
	}
}

func TestNativeSSHBastionRejectsTunnelsExecAndEnforcesIdleTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-bastion-idle",
		AllowedUser:     "opsadmin",
		AllowedPassword: "idle-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "bastion-idle.db")
	st, err := store.Open(dbPath)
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
		DBPath:            dbPath,
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		SessionTTL:        time.Hour,
		SSHIdleTimeout:    350 * time.Millisecond,
		MaxRecordingBytes: 1024 * 1024,
		SSHListenAddr:     "127.0.0.1:0",
		VaultKey:          key,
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

	bastionLn, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer bastionLn.Close()

	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "idle-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "idle-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-bastion-idle",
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
		"reason":           "Bastion security boundaries test",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

	mintAndDial := func() *ssh.Client {
		t.Helper()
		var tOut struct {
			Ticket sshproxy.BastionTicket `json:"ticket"`
		}
		httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/ssh-bastion-ticket", opCookie, nil, http.StatusCreated, &tOut)
		cl, err := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
			User:            tOut.Ticket.Token,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         5 * time.Second,
		})
		if err != nil {
			t.Fatalf("dial bastion: %v", err)
		}
		return cl
	}

	// 1. Port forwarding (direct-tcpip) and non-interactive exec must be refused & audited!
	cl1 := mintAndDial()
	if fwdConn, fwdErr := cl1.Dial("tcp", "127.0.0.1:80"); fwdErr == nil {
		fwdConn.Close()
		t.Fatalf("SECURITY FAILURE: direct-tcpip port forwarding was permitted!")
	}
	ses1, err := cl1.NewSession()
	if err == nil {
		if runErr := ses1.Run("id"); runErr == nil {
			t.Fatalf("SECURITY FAILURE: non-interactive exec was permitted!")
		}
		ses1.Close()
	}
	cl1.Close()

	// 2. Interactive shell that sits idle past 350ms MUST be auto-terminated by ISM-0428 idle timeout!
	cl2 := mintAndDial()
	defer cl2.Close()
	ses2, err := cl2.NewSession()
	if err != nil {
		t.Fatalf("new idle session: %v", err)
	}
	defer ses2.Close()
	_ = ses2.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1})
	stdin2, _ := ses2.StdinPipe()
	defer stdin2.Close()
	stdout2, _ := ses2.StdoutPipe()
	if err := ses2.Shell(); err != nil {
		t.Fatalf("start idle shell: %v", err)
	}
	// Drain until server closes stream on idle timeout.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.ReadAll(stdout2)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatalf("native SSH bastion session did not terminate after ISM-0428 idle timeout")
	}
	if !registry.WaitIdle(4 * time.Second) {
		t.Fatalf("registry did not drain idle native SSH session")
	}

	refusedEv, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.bastion_channel_refused"}, true)
	if len(refusedEv) < 2 {
		t.Fatalf("expected >=2 session.bastion_channel_refused events (direct-tcpip + exec), got %d", len(refusedEv))
	}
	idleEv, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.idle_timeout"}, true)
	if len(idleEv) == 0 {
		t.Fatalf("expected session.idle_timeout event for idle native bastion session")
	}
}
