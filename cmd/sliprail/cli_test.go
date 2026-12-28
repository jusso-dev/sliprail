package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func execCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := runCLIWithIO(args, cliIO{Out: &out, Err: &errBuf})
	return code, out.String(), errBuf.String()
}

func TestOperatorCLIEndToEndWorkflow(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-cli-target",
		AllowedUser:     "opsadmin",
		AllowedPassword: "cli-vault-secret-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()
	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	dbPath := filepath.Join(tmpDir, "cli.db")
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
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)

	bastionLn, bastionFP, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer bastionLn.Close()

	compSvc := compliance.NewService(st, cfg, auditLog, credBroker, pamSvc)
	apiSrv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes, compSvc.RegisterRoutes)
	httpSrv := httptest.NewServer(apiSrv)
	defer httpSrv.Close()

	// Seed a local credential + SSH target via services.
	admin, _, _, err := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	cred, err := credBroker.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: string(admin.Role)}, broker.CreateInput{
		Name:     "cli-ssh-cred",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "opsadmin",
		Password: "cli-vault-secret-password",
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	reqApproval := true
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "prod-syd-cli-host",
		Protocol:           pam.ProtocolSSH,
		Environment:        pam.EnvProduction,
		Hostname:           sshHost,
		Port:               sshPort,
		CredentialID:       cred.ID,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		ApprovalsRequired:  1,
		Tags:               []string{"sydney", "payments"},
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	opSession := filepath.Join(tmpDir, "op-session.json")
	appSession := filepath.Join(tmpDir, "app-session.json")

	// 1. Operator signs in using real local Argon2id password via --password-env and checks 0600 mode.
	t.Setenv("TEST_SLIPRAIL_PW", auth.DemoPassword)
	code, out, errOut := execCLI("login", "--server", httpSrv.URL, "--email", "alice.operator@acme.demo", "--password-env", "TEST_SLIPRAIL_PW", "--session-file", opSession)
	if code != 0 {
		t.Fatalf("operator password login failed (code=%d): out=%s err=%s", code, out, errOut)
	}
	info, err := os.Stat(opSession)
	if err != nil {
		t.Fatalf("stat op session: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 session permissions, got %o", perm)
	}

	// Wrong password must fail with exit code 1.
	t.Setenv("TEST_BAD_PW", "WrongPassword!999")
	if badCode, _, _ := execCLI("login", "--server", httpSrv.URL, "--email", "alice.operator@acme.demo", "--password-env", "TEST_BAD_PW", "--session-file", filepath.Join(tmpDir, "bad.json")); badCode != 1 {
		t.Fatalf("expected exit 1 on wrong password, got %d", badCode)
	}

	// 2. Whoami and Targets listing (JSON + protocol filter).
	code, out, errOut = execCLI("whoami", "--session-file", opSession, "--json")
	if code != 0 || !strings.Contains(out, "alice.operator@acme.demo") {
		t.Fatalf("whoami failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = execCLI("targets", "--protocol", "ssh", "--env", "production", "--session-file", opSession, "--json")
	if code != 0 {
		t.Fatalf("targets failed: code=%d err=%s", code, errOut)
	}
	var targetsResp struct {
		Targets []pam.Target `json:"targets"`
	}
	if err := json.Unmarshal([]byte(out), &targetsResp); err != nil || len(targetsResp.Targets) != 1 || targetsResp.Targets[0].ID != target.ID {
		t.Fatalf("unexpected targets output: %s (err=%v)", out, err)
	}

	// 3. Approver signs in using --demo mode.
	code, _, errOut = execCLI("login", "--server", httpSrv.URL, "--email", "bob.approver@acme.demo", "--demo", "--session-file", appSession)
	if code != 0 {
		t.Fatalf("approver demo login failed: code=%d err=%s", code, errOut)
	}

	// 4. Operator runs `sliprail cli request --target prod-syd-cli-host --wait` in a goroutine while approver lists & approves it!
	type waitRes struct {
		code   int
		out    string
		errOut string
	}
	waitCh := make(chan waitRes, 1)
	go func() {
		c, o, e := execCLI("request",
			"--target", "prod-syd-cli-host",
			"--duration", "15",
			"--reason", "Investigate Sydney production latency via CLI",
			"--ticket", "CHG-CLI-65",
			"--wait",
			"--wait-timeout", "15",
			"--poll-interval-ms", "40",
			"--session-file", opSession,
			"--json",
		)
		waitCh <- waitRes{c, o, e}
	}()

	// Poll pending requests as approver until the operator's request appears.
	var pendingID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rc, ro, _ := execCLI("requests", "--status", "pending", "--session-file", appSession, "--json")
		if rc == 0 {
			var listResp struct {
				Requests []pam.AccessRequest `json:"requests"`
			}
			if json.Unmarshal([]byte(ro), &listResp) == nil && len(listResp.Requests) > 0 {
				pendingID = listResp.Requests[0].ID
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if pendingID == "" {
		t.Fatalf("approver never saw pending CLI request")
	}

	// Approver approves from terminal!
	code, out, errOut = execCLI("approve", "--id", pendingID, "--note", "Approved from terminal CLI", "--session-file", appSession, "--json")
	if code != 0 {
		t.Fatalf("cli approve failed: code=%d out=%s err=%s", code, out, errOut)
	}

	wr := <-waitCh
	if wr.code != 0 {
		t.Fatalf("cli request --wait failed: code=%d out=%s err=%s", wr.code, wr.out, wr.errOut)
	}
	var approvedResp struct {
		Request pam.AccessRequest `json:"request"`
	}
	if err := json.Unmarshal([]byte(wr.out), &approvedResp); err != nil || approvedResp.Request.Status != pam.RequestApproved {
		t.Fatalf("expected approved request from --wait, got %s (err=%v)", wr.out, err)
	}

	// 5. Operator mints a native SSH bastion ticket via `sliprail cli ssh --grant <id> --print-only --json`
	// and connects to the real native SSH bastion listener to prove zero-exposure brokering!
	code, out, errOut = execCLI("ssh", "--grant", pendingID, "--print-only", "--session-file", opSession, "--json")
	if code != 0 {
		t.Fatalf("cli ssh --print-only failed: code=%d out=%s err=%s", code, out, errOut)
	}
	var sshResp struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	if err := json.Unmarshal([]byte(out), &sshResp); err != nil {
		t.Fatalf("parse ssh ticket json: %v (%s)", err, out)
	}
	if !strings.HasPrefix(sshResp.Ticket.Token, "bstr_") || sshResp.Ticket.HostFingerprint != bastionFP {
		t.Fatalf("unexpected bastion ticket: %+v", sshResp.Ticket)
	}

	// Dial the live native bastion listener using the CLI-minted ticket and pin its SHA-256 host key!
	sshClient, err := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
		User: sshResp.Ticket.Token,
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) { return nil, nil })},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if got := ssh.FingerprintSHA256(key); got != sshResp.Ticket.HostFingerprint {
				return os.ErrPermission
			}
			return nil
		},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial bastion with CLI-minted ticket: %v", err)
	}
	_ = sshClient.Close()

	// 6. Test deny workflow via CLI.
	code, out, errOut = execCLI("request", "--target", target.ID, "--duration", "10", "--reason", "Request to deny", "--ticket", "CHG-CLI-66", "--session-file", opSession, "--json")
	if code != 0 {
		t.Fatalf("second cli request failed: %d %s", code, errOut)
	}
	var secondReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal([]byte(out), &secondReq)
	code, out, errOut = execCLI("deny", "--id", secondReq.Request.ID, "--note", "Missing change window", "--session-file", appSession, "--json")
	if code != 0 || !strings.Contains(out, `"denied"`) {
		t.Fatalf("cli deny failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 7. Extend active approved grant, invoke break-glass, schedule future request, revoke grant, and verify completions!
	code, out, errOut = execCLI("extend", "--id", pendingID, "--add-minutes", "15", "--note", "Need extra verification", "--session-file", appSession, "--json")
	if code != 0 || !strings.Contains(out, pendingID) {
		t.Fatalf("cli extend failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("revoke", "--id", pendingID, "--reason", "Completed early", "--session-file", appSession, "--json")
	if code != 0 || !strings.Contains(out, `"revoked"`) {
		t.Fatalf("cli revoke failed: code=%d out=%s err=%s", code, out, errOut)
	}

	code, out, errOut = execCLI("break-glass",
		"--target", "prod-syd-cli-host",
		"--duration", "10",
		"--ticket", "INC-CLI-911",
		"--reason", "Emergency production outage recovery from terminal",
		"--session-file", opSession,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"is_break_glass":true`) {
		t.Fatalf("cli break-glass failed: code=%d out=%s err=%s", code, out, errOut)
	}

	futureStart := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	code, out, errOut = execCLI("request",
		"--target", "prod-syd-cli-host",
		"--duration", "15",
		"--ticket", "CHG-CLI-78",
		"--reason", "Scheduled maintenance window request via CLI",
		"--starts-at", futureStart,
		"--session-file", opSession,
		"--json",
	)
	if code != 0 || !strings.Contains(out, `"starts_at"`) {
		t.Fatalf("cli scheduled request failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Shell completion generation (bash, zsh, and unsupported error).
	if c, o, _ := execCLI("completion", "bash"); c != 0 || !strings.Contains(o, "_sliprail_completions") {
		t.Fatalf("cli completion bash failed: code=%d out=%s", c, o)
	}
	if c, o, _ := execCLI("completion", "zsh"); c != 0 || !strings.Contains(o, "#compdef sliprail") {
		t.Fatalf("cli completion zsh failed: code=%d out=%s", c, o)
	}
	if c, _, _ := execCLI("completion", "fish"); c != 2 {
		t.Fatalf("expected exit 2 for unsupported shell completion, got %d", c)
	}

	// 8. Sessions list, remote posture, WORM checkpoint, signed audit archive, and --mine/--status filters.
	code, _, errOut = execCLI("sessions", "--session-file", appSession, "--json")
	if code != 0 {
		t.Fatalf("cli sessions failed: code=%d err=%s", code, errOut)
	}

	audSession := filepath.Join(tmpDir, "aud-session.json")
	if c, _, e := execCLI("login", "--server", httpSrv.URL, "--email", "dave.auditor@acme.demo", "--demo", "--session-file", audSession); c != 0 {
		t.Fatalf("auditor login failed: code=%d err=%s", c, e)
	}

	code, out, errOut = execCLI("posture", "--session-file", audSession, "--json")
	if code != 0 || !strings.Contains(out, `"audit.hash_chain"`) {
		t.Fatalf("cli posture failed: code=%d out=%s err=%s", code, out, errOut)
	}

	cpFile := filepath.Join(tmpDir, "worm-checkpoint.json")
	code, out, errOut = execCLI("checkpoint", "--out", cpFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved a checkpoint of the audit log") {
		t.Fatalf("cli checkpoint failed: code=%d out=%s err=%s", code, out, errOut)
	}
	cpRaw, err := os.ReadFile(cpFile)
	if err != nil {
		t.Fatalf("read checkpoint file: %v", err)
	}
	var savedCP audit.Checkpoint
	if err := json.Unmarshal(cpRaw, &savedCP); err != nil || savedCP.HeadHash == "" {
		t.Fatalf("invalid saved checkpoint: %v %s", err, string(cpRaw))
	}

	archFile := filepath.Join(tmpDir, "audit-ledger.zip")
	code, out, errOut = execCLI("archive", "--out", archFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the signed archive of the audit log") {
		t.Fatalf("cli archive failed: code=%d out=%s err=%s", code, out, errOut)
	}
	archRaw, err := os.ReadFile(archFile)
	if err != nil {
		t.Fatalf("read archive zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(archRaw), int64(len(archRaw)))
	if err != nil || len(zr.File) != 4 {
		t.Fatalf("expected 4 files in downloaded audit archive zip, got err=%v count=%d", err, len(zr.File))
	}

	// Target --tag and --status filters and requests --mine filter.
	code, out, errOut = execCLI("targets", "--tag", "payments", "--status", "active", "--session-file", opSession, "--json")
	if code != 0 || !strings.Contains(out, "prod-syd-cli-host") {
		t.Fatalf("cli targets --tag payments --status active failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("targets", "--status", "maintenance", "--session-file", opSession, "--json")
	if code != 0 || strings.Contains(out, "prod-syd-cli-host") {
		t.Fatalf("cli targets --status maintenance should not include active target: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("requests", "--mine", "--session-file", opSession, "--json")
	if code != 0 || !strings.Contains(out, "alice.operator@acme.demo") {
		t.Fatalf("cli requests --mine failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 9. Admin CLI operations: fleet health-check, verify-recordings, and unlock by email.
	admSession := filepath.Join(tmpDir, "adm-session.json")
	if c, _, e := execCLI("login", "--server", httpSrv.URL, "--email", "carol.admin@acme.demo", "--demo", "--session-file", admSession); c != 0 {
		t.Fatalf("admin login failed: code=%d err=%s", c, e)
	}
	// Operator cannot run fleet health-check (403 -> exit 1).
	if c, _, _ := execCLI("health-check", "--session-file", opSession); c != 1 {
		t.Fatalf("expected operator health-check to fail with exit 1, got %d", c)
	}
	code, out, errOut = execCLI("health-check", "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"passed":1`) {
		t.Fatalf("admin cli health-check failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("verify-recordings", "--session-file", audSession, "--json")
	if code != 0 || !strings.Contains(out, `"all_intact":true`) {
		t.Fatalf("auditor cli verify-recordings failed: code=%d out=%s err=%s", code, out, errOut)
	}
	// Create a local user, trigger persistent lockout via 5 bad logins, then unlock by email via CLI!
	lockedUser, err := authSvc.CreateLocalUser(ctx, "cli.locked@acme.demo", "CLI Locked User", auth.RoleOperator, "quokka-sandbar-teapot")
	if err != nil {
		t.Fatalf("create local user for cli unlock test: %v", err)
	}
	for i := 0; i < 5; i++ {
		_, _, _, _ = authSvc.AuthenticateLocal(ctx, lockedUser.Email, "WrongPass!999", "127.0.0.1", "test")
	}
	code, out, errOut = execCLI("unlock", "--user", lockedUser.Email, "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"unlocked":true`) {
		t.Fatalf("admin cli unlock failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 10. SOC CLI operations: audit query, SSH CA cert revocation, and KRL spec export.
	code, out, errOut = execCLI("audit", "--action", "access.break_glass_invoked", "--severity", "critical", "--limit", "10", "--session-file", audSession, "--json")
	if code != 0 || !strings.Contains(out, `"access.break_glass_invoked"`) {
		t.Fatalf("auditor cli audit failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("revoke-cert", "--serial", "42", "--reason", "CLI KRL smoke revocation", "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"serial":42`) {
		t.Fatalf("admin cli revoke-cert failed: code=%d out=%s err=%s", code, out, errOut)
	}
	krlFile := filepath.Join(tmpDir, "sliprail-krl.spec")
	code, out, errOut = execCLI("krl", "--out", krlFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the list of") {
		t.Fatalf("auditor cli krl failed: code=%d out=%s err=%s", code, out, errOut)
	}
	krlRaw, err := os.ReadFile(krlFile)
	if err != nil || !strings.Contains(string(krlRaw), "serial: 42\n") {
		t.Fatalf("expected serial: 42 in saved KRL spec, got err=%v content=%q", err, string(krlRaw))
	}

	// Seed a session + audited commands and verify `sliprail cli commands` (JSON, --flagged, and --csv --out).
	pending, err := pamSvc.GetRequest(ctx, pendingID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:         "cli-cmd-sess-1",
		GrantID:    pendingID,
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     pending.RequesterID,
		UserEmail:  pending.RequesterEmail,
		Status:     pam.SessionEnded,
		StartedAt:  time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:  time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339),
	})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "session.started", ActorEmail: pending.RequesterEmail, TargetName: target.Name, SessionID: "cli-cmd-sess-1", GrantID: pendingID})
	for i, command := range []string{"id", "cat /etc/shadow"} {
		_ = pamSvc.RecordCommand(ctx, "cli-cmd-sess-1", i+1, float64(i)+0.5, command, false, i == 1, "Sensitive file access")
		_, _ = auditLog.Record(ctx, audit.Entry{Action: "session.command", ActorEmail: pending.RequesterEmail, SessionID: "cli-cmd-sess-1", GrantID: pendingID, Details: map[string]any{"seq": i + 1, "command": command, "redacted": false, "flagged": i == 1}})
	}

	code, out, errOut = execCLI("commands", "--session", "cli-cmd-sess-1", "--flagged", "--json", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "cat /etc/shadow") || strings.Contains(out, `"command":"id"`) {
		t.Fatalf("auditor cli commands --flagged --json failed: code=%d out=%s err=%s", code, out, errOut)
	}
	cmdCSVFile := filepath.Join(tmpDir, "session-commands.csv")
	code, out, errOut = execCLI("commands", "--session", "cli-cmd-sess-1", "--csv", "--out", cmdCSVFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved session commands CSV") {
		t.Fatalf("auditor cli commands --csv failed: code=%d out=%s err=%s", code, out, errOut)
	}
	cmdCSVRaw, err := os.ReadFile(cmdCSVFile)
	if err != nil || !strings.Contains(string(cmdCSVRaw), "seq,elapsed_seconds,recorded_at,redacted,flagged,flag_reason,command") || !strings.Contains(string(cmdCSVRaw), "cat /etc/shadow") {
		t.Fatalf("unexpected exported commands CSV: err=%v body=%q", err, string(cmdCSVRaw))
	}

	// Verify `sliprail cli compliance` (summary, HTML, CSV, JSON, and operator RBAC refusal).
	if code, _, _ := execCLI("compliance", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator cli compliance to be refused (403), got code=%d", code)
	}
	code, out, errOut = execCLI("compliance", "--days", "30", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "outside Sliprail") || !strings.Contains(out, "ISM-0428") {
		t.Fatalf("auditor cli compliance summary failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, errOut := execCLI("compliance", "--framework", "nist", "--session-file", audSession); code != 2 || !strings.Contains(errOut, "asd-essentials") {
		t.Fatalf("expected an unknown framework to be refused, got code=%d err=%s", code, errOut)
	}
	code, out, errOut = execCLI("compliance", "--framework", "asd-essentials", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "ASD Essentials") || strings.Contains(out, "ML1") || strings.Contains(out, "Essential Eight") {
		t.Fatalf("the ASD Essentials summary must not have maturity levels: code=%d out=%s err=%s", code, out, errOut)
	}
	compHTMLFile := filepath.Join(tmpDir, "e8-report.html")
	code, out, errOut = execCLI("compliance", "--days", "30", "--format", "html", "--out", compHTMLFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the evidence report (HTML") {
		t.Fatalf("auditor cli compliance html failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if htmlRaw, err := os.ReadFile(compHTMLFile); err != nil || !strings.Contains(string(htmlRaw), "<!DOCTYPE html>") || !strings.Contains(string(htmlRaw), "Essential Eight") {
		t.Fatalf("unexpected exported compliance HTML: err=%v len=%d", err, len(htmlRaw))
	}
	compCSVFile := filepath.Join(tmpDir, "e8-controls.csv")
	code, out, errOut = execCLI("compliance", "--days", "30", "--format", "csv", "--out", compCSVFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the evidence report (CSV") {
		t.Fatalf("auditor cli compliance csv failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if csvRaw, err := os.ReadFile(compCSVFile); err != nil || !strings.Contains(string(csvRaw), "organisation,generated_at_au,window_days,calculated_maturity_level,framework,control_id") || !strings.Contains(string(csvRaw), "ISM-1507") {
		t.Fatalf("unexpected exported compliance CSV: err=%v body=%q", err, string(csvRaw))
	}
	code, out, errOut = execCLI("compliance", "--days", "30", "--json", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, `"requirements"`) || !strings.Contains(out, `"audit_integrity"`) {
		t.Fatalf("auditor cli compliance --json failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli freeze` (status, RBAC refusal for operator, enable, status active, lift).
	code, out, errOut = execCLI("freeze", "status", "--session-file", opSession)
	if code != 0 || !strings.Contains(out, "Access is not frozen.") {
		t.Fatalf("cli freeze status failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := execCLI("freeze", "enable", "--reason", "Unauthorised operator attempt", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator freeze enable refused (403), got code=%d", code)
	}
	code, out, errOut = execCLI("freeze", "enable", "--reason", "SOC drill P1 containment", "--kill-sessions", "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"frozen":true`) {
		t.Fatalf("admin cli freeze enable failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("freeze", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "All access is FROZEN") {
		t.Fatalf("cli freeze active check failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("freeze", "lift", "--reason", "SOC drill concluded", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "lifted") {
		t.Fatalf("admin cli freeze lift failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli targets-export` and `sliprail cli targets-import` (--dry-run and live apply).
	exportFile := filepath.Join(tmpDir, "targets-export.json")
	code, out, errOut = execCLI("targets-export", "--out", exportFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the targets") {
		t.Fatalf("auditor cli targets-export failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if raw, err := os.ReadFile(exportFile); err != nil || !strings.Contains(string(raw), "prod-syd-cli-host") {
		t.Fatalf("unexpected exported targets bundle: err=%v body=%s", err, string(raw))
	}
	importFile := filepath.Join(tmpDir, "targets-import.json")
	importPayload := `{"targets":[{"name":"mel-gitops-cli-01","protocol":"ssh","hostname":"10.20.0.50","port":22,"environment":"staging","eam_tier":2,"network_path":"direct","max_duration_minutes":30}]}`
	if err := os.WriteFile(importFile, []byte(importPayload), 0o600); err != nil {
		t.Fatalf("write import payload: %v", err)
	}
	code, out, errOut = execCLI("targets-import", "--file", importFile, "--dry-run", "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"dry_run":true`) || !strings.Contains(out, `"mel-gitops-cli-01"`) {
		t.Fatalf("admin cli targets-import --dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("targets-import", "--file", importFile, "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "Imported: 1 new, 0 ") {
		t.Fatalf("admin cli targets-import apply failed: code=%d out=%s err=%s", code, out, errOut)
	}

	if err := os.WriteFile(importFile, []byte(strings.Replace(importPayload, "10.20.0.50", "10.20.0.51", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = execCLI("targets-import", "--file", importFile, "--dry-run", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "0 new, 1 changed, 0 the same") || !strings.Contains(out, "  hostname: 10.20.0.50 -> 10.20.0.51\n") {
		t.Fatalf("the preview does not say what would change: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli policies-export` and `sliprail cli policies-import` (--dry-run, apply, and symlink refusal).
	polImportFile := filepath.Join(tmpDir, "policies-import.json")
	polPayload := `{"policies":[{"name":"gitops-block-mkfs","pattern":"\\bmkfs\\b","action":"kill","reason":"Block raw disk formatting on sovereign hosts","max_eam_tier":2,"enabled":true}]}`
	if err := os.WriteFile(polImportFile, []byte(polPayload), 0o600); err != nil {
		t.Fatalf("write policies import payload: %v", err)
	}
	code, out, errOut = execCLI("policies-import", "--file", polImportFile, "--dry-run", "--session-file", admSession, "--json")
	if code != 0 || !strings.Contains(out, `"dry_run":true`) || !strings.Contains(out, `"gitops-block-mkfs"`) {
		t.Fatalf("admin cli policies-import --dry-run failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("policies-import", "--file", polImportFile, "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "Imported: 1 new, 0 ") {
		t.Fatalf("admin cli policies-import apply failed: code=%d out=%s err=%s", code, out, errOut)
	}
	polExportFile := filepath.Join(tmpDir, "policies-export.json")
	code, out, errOut = execCLI("policies-export", "--out", polExportFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the command rules") {
		t.Fatalf("auditor cli policies-export failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if raw, err := os.ReadFile(polExportFile); err != nil || !strings.Contains(string(raw), "gitops-block-mkfs") {
		t.Fatalf("unexpected exported policies bundle: err=%v body=%s", err, string(raw))
	}
	polSymlink := filepath.Join(tmpDir, "pol-symlink.json")
	if err := os.Symlink(polImportFile, polSymlink); err != nil {
		t.Fatalf("create policy symlink: %v", err)
	}
	if code, _, _ := execCLI("policies-import", "--file", polSymlink, "--dry-run", "--session-file", admSession); code != 1 {
		t.Fatalf("expected policies-import to refuse symlink input, got code=%d", code)
	}

	// Verify `sliprail cli policy-test` against saved GitOps kill rule, built-in evasion rule, clean allow, draft rule, and --fail-on-match.
	code, out, errOut = execCLI("policy-test", "--cmd", "uptime", "--tier", "0", "--fail-on-match", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "allowed, no rule matches") {
		t.Fatalf("expected benign command allowed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("policy-test", "--cmd", "mkfs.ext4 /dev/sdb", "--tier", "1", "--fail-on-match", "--session-file", audSession)
	if code != 3 || !strings.Contains(out, "blocked before it runs") || !strings.Contains(out, "gitops-block-mkfs") {
		t.Fatalf("expected custom kill guardrail exit code 3: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("policy-test", "--cmd", "c'a't /tmp/../etc/shadow", "--tier", "0", "--session-file", audSession, "--json")
	if code != 0 || !strings.Contains(out, `"effective_action":"alert"`) || !strings.Contains(out, "credential-file-access") {
		t.Fatalf("expected obfuscated built-in shadow read alerted in JSON mode: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("policy-test", "--cmd", "psql -c 'DROP DATABASE prod'", "--tier", "0", "--draft-name", "no-drop-db", "--draft-pattern", "(?i)\\bdrop\\s+database\\b", "--draft-action", "kill", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "blocked before it runs") || !strings.Contains(out, "no-drop-db") {
		t.Fatalf("expected draft kill rule simulation match: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli users` (role/no-mfa/JSON filters + operator 403 refusal).
	if code, _, _ := execCLI("users", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator cli users refused (403), got code=%d", code)
	}
	code, out, errOut = execCLI("users", "--role", "admin", "--no-mfa", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "carol.admin@acme.demo") || !strings.Contains(out, "MFA") {
		t.Fatalf("auditor cli users table failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("users", "--role", "auditor", "--json", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "dave.auditor@acme.demo") {
		t.Fatalf("auditor cli users --json failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := execCLI("users", "--role", "superuser", "--session-file", audSession); code != 2 {
		t.Fatalf("expected invalid --role to exit 2, got code=%d", code)
	}

	// Verify `sliprail cli access-review` and `revalidate` (auditor reads, admin confirms, self-review refused).
	code, out, errOut = execCLI("access-review", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "REVALIDATE_BY") || !strings.Contains(out, "alice.operator@acme.demo") {
		t.Fatalf("auditor access-review failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("access-review", "--due", "--json", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, `"reviews":[]`) {
		t.Fatalf("expected no fresh accounts due for review: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := execCLI("revalidate", "--user", "alice.operator@acme.demo", "--session-file", admSession); code != 2 {
		t.Fatalf("expected missing --note to exit 2, got code=%d", code)
	}
	if code, _, errOut := execCLI("revalidate", "--user", "nobody@acme.demo", "--note", "Quarterly access review", "--session-file", admSession); code != 1 || !strings.Contains(errOut, "no account matches") {
		t.Fatalf("expected unknown account refused, got code=%d err=%s", code, errOut)
	}
	code, out, errOut = execCLI("revalidate", "--user", "alice.operator@acme.demo, dave.auditor@acme.demo", "--note", "Quarterly access review", "--session-file", admSession)
	if code != 0 || strings.Count(out, "Revalidated ") != 2 {
		t.Fatalf("admin revalidate failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, errOut := execCLI("revalidate", "--user", "carol.admin@acme.demo", "--note", "Quarterly access review", "--session-file", admSession); code != 1 || !strings.Contains(errOut, "another administrator") {
		t.Fatalf("expected self-revalidation refused, got code=%d err=%s", code, errOut)
	}

	// Verify `sliprail cli target-maintenance` (pause, targets --status maintenance, resume, flag validation, RBAC).
	if code, _, _ := execCLI("target-maintenance", "--target", "mel-gitops-cli-01", "--pause", "--resume", "--session-file", admSession); code != 2 {
		t.Fatalf("expected mutually exclusive --pause/--resume to exit 2, got code=%d", code)
	}
	if code, _, _ := execCLI("target-maintenance", "--target", "mel-gitops-cli-01", "--pause", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator target-maintenance refused (403), got code=%d", code)
	}
	code, out, errOut = execCLI("target-maintenance", "--target", "mel-gitops-cli-01", "--pause", "--kill-sessions", "--reason", "Kernel patching window", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "is paused") {
		t.Fatalf("admin cli target-maintenance --pause failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("targets", "--status", "maintenance", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, "mel-gitops-cli-01") {
		t.Fatalf("expected paused target listed under --status maintenance: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("target-maintenance", "--target", "mel-gitops-cli-01", "--resume", "--reason", "Patching complete", "--json", "--session-file", admSession)
	if code != 0 || !strings.Contains(out, `"enabled":true`) {
		t.Fatalf("admin cli target-maintenance --resume failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli audit-export` (JSONL -> offline verify-audit, CEF, CSV, invalid format exit 2, RBAC refusal).
	if code, _, _ := execCLI("audit-export", "--format", "xml", "--session-file", audSession); code != 2 {
		t.Fatalf("expected invalid audit-export format to exit 2, got code=%d", code)
	}
	if code, _, _ := execCLI("audit-export", "--format", "jsonl", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator audit-export refused (403), got code=%d", code)
	}
	jsonlOutFile := filepath.Join(tmpDir, "cli-audit-export.jsonl")
	code, out, errOut = execCLI("audit-export", "--format", "jsonl", "--out", jsonlOutFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the audit log as JSONL") {
		t.Fatalf("auditor cli audit-export jsonl failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if vCode := runVerifyAudit([]string{"--file", jsonlOutFile}); vCode != 0 {
		t.Fatalf("offline verify-audit on cli audit-export JSONL failed with exit %d", vCode)
	}
	code, out, errOut = execCLI("audit-export", "--format", "cef", "--severity", "critical", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "CEF:0|Sliprail|Sliprail|") {
		t.Fatalf("auditor cli audit-export cef failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = execCLI("audit-export", "--format", "csv", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "seq,timestamp,event_id,action,outcome,severity") {
		t.Fatalf("auditor cli audit-export csv failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Verify `sliprail cli evidence` (download forensic ZIP bundle -> offline VerifyEvidenceBundleFile + flag/RBAC checks).
	if code, _, _ := execCLI("evidence", "--session", "cli-cmd-sess-1", "--session-file", audSession); code != 2 {
		t.Fatalf("expected missing --out on cli evidence to exit 2, got code=%d", code)
	}
	if code, _, _ := execCLI("evidence", "--session", "cli-cmd-sess-1", "--out", filepath.Join(tmpDir, "op-denied.zip"), "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator downloading another user's evidence bundle refused, got code=%d", code)
	}
	evZip := filepath.Join(tmpDir, "cli-evidence-bundle.zip")
	code, out, errOut = execCLI("evidence", "--session", "cli-cmd-sess-1", "--out", evZip, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the evidence bundle") {
		t.Fatalf("auditor cli evidence failed: code=%d out=%s err=%s", code, out, errOut)
	}
	bundleRes := VerifyEvidenceBundleFile(evZip, nil)
	if !bundleRes.Valid || bundleRes.FilesVerified == 0 || bundleRes.SessionID != "cli-cmd-sess-1" {
		t.Fatalf("offline verify-bundle on cli evidence download failed: %+v", bundleRes)
	}

	// Verify `sliprail cli token-create`, `tokens`, and `token-revoke` (0600 secret capture, live Bearer auth, RBAC, and immediate revocation).
	if code, _, _ := execCLI("token-create", "--name", "no-scopes", "--session-file", audSession); code != 2 {
		t.Fatalf("expected missing --scopes to exit 2, got code=%d", code)
	}
	if code, _, _ := execCLI("token-create", "--name", "bad-days", "--scopes", "audit:read", "--days", "0", "--session-file", audSession); code != 2 {
		t.Fatalf("expected --days 0 to exit 2, got code=%d", code)
	}
	if code, _, _ := execCLI("tokens", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator cli tokens refused (403), got code=%d", code)
	}
	tokFile := filepath.Join(tmpDir, "siem-collector.token")
	code, out, errOut = execCLI("token-create", "--name", "wedgetail-siem-collector", "--scopes", "audit:read,compliance:read", "--days", "30", "--out", tokFile, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "which only you can read") {
		t.Fatalf("auditor cli token-create --out failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out, "slp_") && strings.Count(out, "slp_") > 1 {
		t.Fatalf("token-create --out should not print raw bearer secret to stdout: %s", out)
	}
	fi, statErr := os.Stat(tokFile)
	if statErr != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 secret file at %s, err=%v mode=%v", tokFile, statErr, fi.Mode().Perm())
	}
	rawBearerBytes, readErr := os.ReadFile(tokFile)
	if readErr != nil {
		t.Fatalf("read token file: %v", readErr)
	}
	bearer := strings.TrimSpace(string(rawBearerBytes))
	if !strings.HasPrefix(bearer, "slp_") || strings.Contains(out, bearer) {
		t.Fatalf("invalid saved bearer token or secret leaked to stdout")
	}

	// Verify the CLI-issued automation token authenticates read-only GET /api/v1/audit/verify.
	verifyReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/audit/verify", nil)
	verifyReq.Header.Set("Authorization", "Bearer "+bearer)
	verifyResp, vErr := http.DefaultClient.Do(verifyReq)
	if vErr != nil || verifyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected CLI-issued bearer token to pass /api/v1/audit/verify, err=%v resp=%v", vErr, verifyResp)
	}
	_ = verifyResp.Body.Close()

	// Verify `sliprail cli tokens --active` lists the newly issued token.
	code, out, errOut = execCLI("tokens", "--active", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "wedgetail-siem-collector") || !strings.Contains(out, "audit:read,compliance:read") {
		t.Fatalf("auditor cli tokens --active failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Revoke by active token name and confirm immediate HTTP 401 rejection.
	code, out, errOut = execCLI("token-revoke", "--id", "wedgetail-siem-collector", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "no longer works") {
		t.Fatalf("auditor cli token-revoke by name failed: code=%d out=%s err=%s", code, out, errOut)
	}
	verifyReq2, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/api/v1/audit/verify", nil)
	verifyReq2.Header.Set("Authorization", "Bearer "+bearer)
	verifyResp2, vErr2 := http.DefaultClient.Do(verifyReq2)
	if vErr2 != nil || verifyResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked CLI token to return 401, err=%v resp=%v", vErr2, verifyResp2)
	}
	_ = verifyResp2.Body.Close()

	// Verify `sliprail cli credentials`, `ssh-ca`, `sessions-export`, and `requests-export`.
	if code, _, _ := execCLI("credentials", "--session-file", opSession); code != 1 {
		t.Fatalf("expected operator cli credentials refused (403), got code=%d", code)
	}
	if code, _, _ := execCLI("credentials", "--max-age-days", "0", "--session-file", audSession); code != 2 {
		t.Fatalf("expected invalid --max-age-days 0 to exit 2, got code=%d", code)
	}
	code, out, errOut = execCLI("credentials", "--provider", "local", "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "cli-ssh-cred") || strings.Contains(out, "cli-vault-secret-password") {
		t.Fatalf("auditor cli credentials failed or leaked secret: code=%d out=%s err=%s", code, out, errOut)
	}

	caOutPath := filepath.Join(tmpDir, "sliprail_ca.pub")
	if code, _, _ := execCLI("ssh-ca", "--out", caOutPath, "--session-file", audSession); code != 1 {
		t.Fatalf("expected cli ssh-ca --out before CA init to fail cleanly with code 1, got %d", code)
	}
	if _, caErr := credBroker.InitOrRotateSSHCA(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: string(admin.Role)}, false, ""); caErr != nil {
		t.Fatalf("init ssh ca for cli test: %v", caErr)
	}
	code, out, errOut = execCLI("ssh-ca", "--out", caOutPath, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the public key for SSH certificates") {
		t.Fatalf("auditor cli ssh-ca --out failed: code=%d out=%s err=%s", code, out, errOut)
	}
	caKeyBytes, caReadErr := os.ReadFile(caOutPath)
	if caReadErr != nil || !strings.HasPrefix(string(caKeyBytes), "ssh-ed25519 ") {
		t.Fatalf("expected valid OpenSSH Ed25519 CA public key in %s, err=%v content=%q", caOutPath, caReadErr, string(caKeyBytes))
	}

	sesCSVPath := filepath.Join(tmpDir, "sessions.csv")
	code, out, errOut = execCLI("sessions-export", "--out", sesCSVPath, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the sessions as CSV") {
		t.Fatalf("auditor cli sessions-export failed: code=%d out=%s err=%s", code, out, errOut)
	}
	sesCSVBytes, _ := os.ReadFile(sesCSVPath)
	if !strings.Contains(string(sesCSVBytes), "cli-cmd-sess-1") {
		t.Fatalf("sessions CSV missing cli-cmd-sess-1: %s", string(sesCSVBytes))
	}

	reqCSVPath := filepath.Join(tmpDir, "requests.csv")
	code, out, errOut = execCLI("requests-export", "--out", reqCSVPath, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the requests as CSV") {
		t.Fatalf("auditor cli requests-export failed: code=%d out=%s err=%s", code, out, errOut)
	}
	reqCSVBytes, _ := os.ReadFile(reqCSVPath)
	if !strings.Contains(string(reqCSVBytes), "prod-syd-cli-host") {
		t.Fatalf("requests CSV missing prod-syd-cli-host: %s", string(reqCSVBytes))
	}

	// Verify paginated audit-export honours --limit/--offset and surfaces truncation warning on stderr.
	pagedAuditPath := filepath.Join(tmpDir, "audit-paged.jsonl")
	code, out, errOut = execCLI("audit-export", "--format", "jsonl", "--limit", "2", "--offset", "1", "--out", pagedAuditPath, "--session-file", audSession)
	if code != 0 || !strings.Contains(out, "Saved the audit log as JSONL") || !strings.Contains(errOut, "only the first 2 events") {
		t.Fatalf("expected paginated audit-export exit 0 with truncation warning, got code=%d out=%s err=%s", code, out, errOut)
	}
	pagedRaw, _ := os.ReadFile(pagedAuditPath)
	if gotLines := len(strings.Split(strings.TrimSpace(string(pagedRaw)), "\n")); gotLines != 2 {
		t.Fatalf("expected 2 JSONL lines in paged audit export, got %d", gotLines)
	}

	// Verify tampered session file with control chars in cookie or non-HTTP URL fails closed.
	badSessPath := filepath.Join(tmpDir, "tampered-session.json")
	_ = os.WriteFile(badSessPath, []byte(`{"server":"http://127.0.0.1:8080","cookie":"sliprail_session=abc\r\nX-Injected: 1"}`), 0o600)
	if code, _, _ := execCLI("whoami", "--session-file", badSessPath); code != 1 {
		t.Fatalf("expected tampered session cookie with CRLF to be rejected, got code=%d", code)
	}
	// Verify writePrivateOutputFile refuses overwriting an existing directory.
	if err := writePrivateOutputFile(tmpDir, []byte("nope")); err == nil {
		t.Fatalf("expected writePrivateOutputFile to refuse overwriting directory %s", tmpDir)
	}

	// Verify bash and zsh shell completions list the new commands.
	for _, sh := range []string{"bash", "zsh"} {
		code, out, errOut = execCLI("completion", sh)
		if code != 0 || !strings.Contains(out, "freeze") || !strings.Contains(out, "targets-export") || !strings.Contains(out, "targets-import") || !strings.Contains(out, "policies-export") || !strings.Contains(out, "policies-import") || !strings.Contains(out, "policy-test") || !strings.Contains(out, "users") || !strings.Contains(out, "target-maintenance") || !strings.Contains(out, "audit-export") || !strings.Contains(out, "evidence") || !strings.Contains(out, "tokens") || !strings.Contains(out, "token-create") || !strings.Contains(out, "token-revoke") || !strings.Contains(out, "credentials") || !strings.Contains(out, "ssh-ca") || !strings.Contains(out, "sessions-export") || !strings.Contains(out, "requests-export") {
			t.Fatalf("cli completion %s missing new subcommands: code=%d err=%s", sh, code, errOut)
		}
	}

	// 11. Logout revokes server session and deletes the local 0600 file.
	code, _, errOut = execCLI("logout", "--session-file", opSession)
	if code != 0 {
		t.Fatalf("cli logout failed: code=%d err=%s", code, errOut)
	}
	if _, err := os.Stat(opSession); !os.IsNotExist(err) {
		t.Fatalf("expected session file removed after logout")
	}
	if code, _, _ := execCLI("whoami", "--session-file", opSession); code != 1 {
		t.Fatalf("expected whoami to fail after logout, got %d", code)
	}
}

func TestTimesAndCountsForPeople(t *testing.T) {
	for in, want := range map[string]string{"": "-", "soon": "soon", "2026-12-27T01:35:55.172Z": time.Date(2026, 12, 27, 1, 35, 55, 0, time.UTC).Local().Format("2 Jan 2006 15:04 MST")} {
		if got := when(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for count, want := range []string{"", " One.", " All 2."} {
		if got := openSessions(count, "One.", "All %d."); got != want {
			t.Errorf("%d: %q, want %q", count, got, want)
		}
	}
}
