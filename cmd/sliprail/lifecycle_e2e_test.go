package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/notify"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// TestSovereignEssentialEightML3FullIncidentLifecycleE2E proves the entire onshore PAM control plane
// end-to-end in a single cohesive scenario: zero static target credentials (ephemeral OpenSSH User CA),
// strict host-key pinning, ITSM ticket policy, Tier 0 four-eyes dual approval, live recorded SSH session,
// sudo password redaction, obfuscated command guardrail detection, kill switch, automatic KRL revocation,
// signed SIEM & webhook telemetry, offline Evidence Bundle / WORM checkpoint verification, windowed audit
// archives, Essential Eight ML3 compliance pack, and online hot backup + DR restore verification.
func TestSovereignEssentialEightML3FullIncidentLifecycleE2E(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "lifecycle.db")
	recDir := filepath.Join(tmpDir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	vaultKeyB64 := base64.StdEncoding.EncodeToString(vaultKey)
	hmacKeyB64 := base64.StdEncoding.EncodeToString(hmacKey)
	webhookSecret := "syd-soc-webhook-hmac-secret-2026"

	// Mock SIEM sink and signed SOC webhook collectors.
	var (
		siemMu       sync.Mutex
		siemEvents   int
		hookMu       sync.Mutex
		hookActions  = map[string]bool{}
		hookVerified int
	)
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lines := strings.Split(strings.TrimSpace(string(body)), "\n")
		siemMu.Lock()
		for _, ln := range lines {
			if strings.TrimSpace(ln) != "" {
				siemEvents++
			}
		}
		siemMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer siemSrv.Close()

	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig := r.Header.Get("X-Sliprail-Signature")
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		_, _ = mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if sig == wantSig {
			evName := r.Header.Get("X-Sliprail-Event")
			hookMu.Lock()
			hookVerified++
			if evName != "" {
				hookActions[evName] = true
			}
			hookMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		BaseURL:              "http://127.0.0.1",
		OrgName:              "Acme Sovereign Bank AU",
		DataResidency:        "Australia (Sydney)",
		DBPath:               dbPath,
		RecordingsDir:        recDir,
		AuthMode:             config.AuthModeLocal,
		DemoMode:             true,
		AllowSelfApproval:    false,
		SessionTTL:           time.Hour,
		SSHIdleTimeout:       15 * time.Minute,
		SSHStrictHostKey:     true,
		MaxRecordingBytes:    8 * 1024 * 1024,
		CredentialMaxAgeDays: 90,
		TicketPattern:        `^(CHG|INC)-[0-9]{4}-[0-9]{4}$`,
		AuditSinkURL:         siemSrv.URL,
		AuditSinkFormat:      "jsonl",
		WebhookURL:           hookSrv.URL,
		WebhookFormat:        "json",
		WebhookSecret:        webhookSecret,
		VaultKey:             vaultKey,
		AuditHMACKey:         hmacKey,
	}

	auditLog := audit.NewLogger(st, hmacKey)
	sink := audit.NewHTTPSink(audit.SinkConfig{
		Endpoint: siemSrv.URL,
		Format:   "jsonl",
	})
	auditLog.SetSink(sink)
	defer sink.Close()

	notifier := notify.NewDispatcher(notify.Config{
		Endpoint: hookSrv.URL,
		Format:   "json",
		Secret:   webhookSecret,
		BaseURL:  cfg.BaseURL,
		OrgName:  cfg.OrgName,
	}, auditLog)
	defer notifier.Close()
	auditLog.AddListener(notifier.HandleAuditEvent)

	authSvc := auth.NewService(st, cfg, auditLog)
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	cipher, _ := vault.NewCipher(vaultKey)
	credBroker := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, vaultKey)
	if err := pamSvc.SetTicketPattern(cfg.TicketPattern); err != nil {
		t.Fatalf("set ticket pattern: %v", err)
	}
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)
	sshGW := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	compSvc := compliance.NewService(st, cfg, auditLog, credBroker, pamSvc)
	apiSrv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc,
		sshGW.RegisterRoutes, compSvc.RegisterRoutes, notifier.RegisterRoutes)
	httpSrv := httptest.NewServer(apiSrv)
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
		t.Fatalf("missing session cookie for %s", email)
		return nil
	}
	doReq := func(method, path string, ck *http.Cookie, body any, want int, out any) []byte {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, httpSrv.URL+path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if ck != nil {
			req.AddCookie(ck)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, resp.StatusCode, want, string(raw))
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("decode %s %s: %v (%s)", method, path, err, string(raw))
			}
		}
		return raw
	}

	adminCk := login("carol.admin@acme.demo")
	opCk := login("alice.operator@acme.demo")
	appCk := login("bob.approver@acme.demo")
	audCk := login("dave.auditor@acme.demo")

	// 1. Initialise Ephemeral OpenSSH User CA and start a passwordless SSH-2 target trusting ONLY that CA!
	var caInit struct {
		SSHCA struct {
			Initialised bool   `json:"initialised"`
			PublicKey   string `json:"public_key"`
		} `json:"ssh_ca"`
	}
	doReq(http.MethodPost, "/api/v1/ssh-ca/init", adminCk, nil, http.StatusOK, &caInit)
	caPubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caInit.SSHCA.PublicKey))
	if err != nil {
		t.Fatalf("parse SSH CA public key: %v", err)
	}

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:    "127.0.0.1:0",
		Hostname:      "syd-core-ledger-01",
		AllowedUser:   "opsadmin",
		TrustedUserCA: caPubKey, // ZERO static password or authorized_key!
	})
	if err != nil {
		t.Fatalf("start CA-only demo sshd: %v", err)
	}
	defer sshd.Close()
	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	// 2. Register Tier 0 four-eyes SSH target without pinned host key yet, verify strict host-key refusal, then probe & pin.
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	doReq(http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-core-ledger-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "production",
		"eam_tier":             0,
		"use_ssh_ca":           true,
		"ssh_cert_principal":   "opsadmin",
		"max_duration_minutes": 30,
		"idle_timeout_minutes": 5,
		"require_approval":     true,
		"approvals_required":   2,
		"require_ticket":       true,
		"exclusive_session":    true,
	}, http.StatusCreated, &tgtOut)

	// 3. ITSM ticket regex enforcement: malformed ticket rejected (400), valid CHG accepted (201).
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Investigate core ledger settlement queue latency",
		"ticket_ref":       "BAD-1",
	}, http.StatusBadRequest, nil)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	doReq(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Investigate core ledger settlement queue latency",
		"ticket_ref":       "CHG-2026-9001",
	}, http.StatusCreated, &reqOut)

	// 4. Four-eyes dual approval: Bob (1/2) -> Bob duplicate rejected (409) -> Carol (2/2 approved).
	doReq(http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, map[string]string{"note": "First approval"}, http.StatusOK, &reqOut)
	if reqOut.Request.Status != pam.RequestPending || reqOut.Request.ApprovalsCount != 1 {
		t.Fatalf("expected pending 1/2 after first approval, got %+v", reqOut.Request)
	}
	doReq(http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", appCk, map[string]string{"note": "Duplicate"}, http.StatusConflict, nil)
	doReq(http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", adminCk, map[string]string{"note": "Second approval"}, http.StatusOK, &reqOut)
	if reqOut.Request.Status != pam.RequestApproved || reqOut.Request.ApprovalsCount != 2 {
		t.Fatalf("expected approved 2/2 after second approval, got %+v", reqOut.Request)
	}

	// 5. Strict host-key pinning refuses unpinned SSH connection until admin probes & pins SHA-256 fingerprint!
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	if _, resp, dErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	}); dErr == nil || (resp != nil && resp.StatusCode != http.StatusForbidden) {
		t.Fatalf("expected strict host-key refusal (403) before pinning, got err=%v resp=%v", dErr, resp)
	}

	var probeOut struct {
		Probe struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"probe"`
	}
	doReq(http.MethodPost, "/api/v1/targets/"+tgtOut.Target.ID+"/probe-host-key", adminCk, nil, http.StatusOK, &probeOut)
	doReq(http.MethodPut, "/api/v1/targets/"+tgtOut.Target.ID, adminCk, map[string]any{
		"name":                 tgtOut.Target.Name,
		"protocol":             tgtOut.Target.Protocol,
		"hostname":             tgtOut.Target.Hostname,
		"port":                 tgtOut.Target.Port,
		"environment":          tgtOut.Target.Environment,
		"eam_tier":             tgtOut.Target.EAMTier,
		"host_key_fingerprint": probeOut.Probe.Fingerprint,
		"use_ssh_ca":           true,
		"ssh_cert_principal":   "opsadmin",
		"max_duration_minutes": 30,
		"idle_timeout_minutes": 5,
		"require_approval":     true,
		"approvals_required":   2,
		"require_ticket":       true,
		"exclusive_session":    true,
	}, http.StatusOK, &tgtOut)

	// 6. Open live recorded WebSocket SSH session via ephemeral OpenSSH User CA certificate!
	wsCtx, wsCancel := context.WithTimeout(ctx, 15*time.Second)
	defer wsCancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial pinned CA SSH session: %v", err)
	}
	defer wsConn.CloseNow()

	type wsFrame struct {
		Type      string `json:"type"`
		Data      string `json:"data"`
		SessionID string `json:"session_id"`
	}
	frames := make(chan wsFrame, 256)
	closedCh := make(chan struct{})
	go func() {
		defer close(closedCh)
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

	var (
		sessionID string
		outBuf    strings.Builder
	)
	waitOut := func(needle string) {
		t.Helper()
		deadline := time.After(8 * time.Second)
		for !strings.Contains(outBuf.String(), needle) {
			select {
			case f := <-frames:
				if f.Type == "session" && f.SessionID != "" {
					sessionID = f.SessionID
				}
				if f.Type == "output" {
					outBuf.WriteString(f.Data)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q (sessionID=%q buf=%q)", needle, sessionID, outBuf.String())
			}
		}
	}
	sendInput := func(s string) {
		msg, _ := json.Marshal(map[string]string{"type": "input", "data": s})
		if err := wsConn.Write(wsCtx, websocket.MessageText, msg); err != nil {
			t.Fatalf("send SSH input: %v", err)
		}
	}

	waitOut("opsadmin@syd-core-ledger-01:~$")
	sendInput("whoami\r")
	waitOut("opsadmin\r\n")

	// Redacted sudo password test: secret must NEVER appear in recording, transcript, or command log!
	sendInput("sudo id\r")
	waitOut("[sudo] password for opsadmin:")
	sendInput("UltraSecretSudo!2026\r")
	waitOut("sudo: id: not available")

	// Shell-obfuscated sensitive file read -> must trigger obfuscation-resistant command guardrail!
	outBuf.Reset()
	sendInput("c'a't /etc/sh\\adow\r")
	waitOut("opsadmin@syd-core-ledger-01:~$")

	// 7. Approver triggers active-session kill switch -> disconnects live WS & auto-revokes SSH User CA cert in KRL!
	doReq(http.MethodPost, "/api/v1/sessions/"+sessionID+"/kill", appCk, map[string]string{
		"reason": "Obfuscated /etc/shadow access attempt on Tier 0 ledger",
	}, http.StatusOK, nil)
	select {
	case <-closedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("SSH session WebSocket did not close after kill switch")
	}

	// Verify automatic KRL revocation contains serial: 1!
	krlRaw := doReq(http.MethodGet, "/api/v1/ssh-ca/revocations?format=krl-spec", audCk, nil, http.StatusOK, nil)
	if !strings.Contains(string(krlRaw), "serial: 1\n") {
		t.Fatalf("expected auto-revoked SSH User CA serial 1 in KRL spec, got:\n%s", string(krlRaw))
	}

	// 8. Verify password redaction, flagged command CSV export, SHA-256 recording sweep, and immutable auditor note.
	time.Sleep(150 * time.Millisecond)
	trRaw := doReq(http.MethodGet, "/api/v1/sessions/"+sessionID+"/transcript", audCk, nil, http.StatusOK, nil)
	if strings.Contains(string(trRaw), "UltraSecretSudo!2026") {
		t.Fatalf("sudo password leaked into session transcript!")
	}
	cmdCSV := doReq(http.MethodGet, "/api/v1/sessions/"+sessionID+"/commands/export?flagged=1", audCk, nil, http.StatusOK, nil)
	if !strings.Contains(string(cmdCSV), "c'a't /etc/sh\\adow") {
		t.Fatalf("expected obfuscated flagged command in CSV export, got:\n%s", string(cmdCSV))
	}

	var sweepOut struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	doReq(http.MethodPost, "/api/v1/sessions/verify-recordings", audCk, nil, http.StatusOK, &sweepOut)
	if !sweepOut.Report.AllIntact || sweepOut.Report.Verified < 1 || sweepOut.Report.Corrupted != 0 {
		t.Fatalf("unexpected recording integrity sweep report: %+v", sweepOut.Report)
	}

	doReq(http.MethodPost, "/api/v1/sessions/"+sessionID+"/notes", audCk, map[string]string{
		"note": "IR-2026-9001 closed: obfuscated /etc/shadow attempt killed and SSH CA cert revoked on KRL.",
	}, http.StatusCreated, nil)

	// 9. Offline cryptographic forensic proofs: Evidence Bundle ZIP, WORM Checkpoint, and Windowed Audit Archive.
	bundleBytes := doReq(http.MethodGet, "/api/v1/sessions/"+sessionID+"/evidence-bundle", audCk, nil, http.StatusOK, nil)
	bundleFile := filepath.Join(tmpDir, "ir-evidence.zip")
	if err := os.WriteFile(bundleFile, bundleBytes, 0o600); err != nil {
		t.Fatalf("write evidence bundle: %v", err)
	}
	if code := runVerifyBundle([]string{"--file", bundleFile, "--hmac-key", hmacKeyB64, "--json"}); code != 0 {
		t.Fatalf("offline verify-bundle failed with exit code %d", code)
	}

	cpBytes := doReq(http.MethodGet, "/api/v1/audit/checkpoint", audCk, nil, http.StatusOK, nil)
	cpFile := filepath.Join(tmpDir, "worm-checkpoint.json")
	if err := os.WriteFile(cpFile, cpBytes, 0o600); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", hmacKeyB64)
	t.Setenv("SLIPRAIL_VAULT_KEY", vaultKeyB64)
	if code := runVerifyCheckpoint([]string{"--checkpoint", cpFile, "--db", dbPath, "--json"}); code != 0 {
		t.Fatalf("offline verify-checkpoint failed with exit code %d", code)
	}

	winZip := doReq(http.MethodGet, "/api/v1/audit/archive?since=2020-01-01&until=2030-12-31", audCk, nil, http.StatusOK, nil)
	zr, err := zip.NewReader(bytes.NewReader(winZip), int64(len(winZip)))
	if err != nil || len(zr.File) != 6 {
		t.Fatalf("expected 6-file windowed signed audit archive, got err=%v count=%d", err, len(zr.File))
	}
	winZipFile := filepath.Join(tmpDir, "windowed-audit-archive.zip")
	if err := os.WriteFile(winZipFile, winZip, 0o600); err != nil {
		t.Fatalf("write windowed audit archive: %v", err)
	}
	if code := runVerifyArchive([]string{"--file", winZipFile, "--hmac-key", hmacKeyB64, "--json"}); code != 0 {
		t.Fatalf("offline verify-archive failed with exit code %d", code)
	}

	jsonlBytes := doReq(http.MethodGet, "/api/v1/audit/export?format=jsonl", audCk, nil, http.StatusOK, nil)
	jsonlFile := filepath.Join(tmpDir, "exported-audit.jsonl")
	if err := os.WriteFile(jsonlFile, jsonlBytes, 0o600); err != nil {
		t.Fatalf("write exported jsonl: %v", err)
	}
	if code := runVerifyAudit([]string{"--file", jsonlFile, "--json"}); code != 0 {
		t.Fatalf("offline verify-audit on exported JSONL failed with exit code %d", code)
	}

	// 10. Compliance Evidence Pack (JSON + HTML) and telemetry delivery verification.
	var compPack compliance.EvidencePack
	doReq(http.MethodGet, "/api/v1/compliance/export?format=json&days=30", audCk, nil, http.StatusOK, &compPack)
	if compPack.Summary.SSHTargetsPinned != 1 || compPack.Summary.SSHCARevokedCerts < 1 || !compPack.Summary.TicketPolicyConfigured || !compPack.AuditIntegrity.Valid {
		t.Fatalf("unexpected ML3 compliance summary: %+v (audit=%+v)", compPack.Summary, compPack.AuditIntegrity)
	}
	htmlPack := doReq(http.MethodGet, "/api/v1/compliance/export?format=html&days=30", audCk, nil, http.StatusOK, nil)
	if !strings.Contains(string(htmlPack), "Essential Eight") || !strings.Contains(string(htmlPack), "Acme Sovereign Bank AU") {
		t.Fatalf("HTML compliance report missing expected organisation or framework text")
	}

	// Flush async SIEM sink and SOC webhook dispatcher before checking deliveries.
	sink.Close()
	notifier.Close()
	siemMu.Lock()
	gotSIEM := siemEvents
	siemMu.Unlock()
	if gotSIEM < 5 {
		t.Fatalf("expected >=5 audit events forwarded to SIEM sink, got %d", gotSIEM)
	}
	hookMu.Lock()
	gotHookCount := hookVerified
	gotKillHook := hookActions["session.killed"]
	gotFlagHook := hookActions["session.command_flagged"]
	gotKRLHook := hookActions["ssh_ca.cert_revoked"]
	gotHostKeyHook := hookActions["session.host_key_unpinned_refused"]
	hookMu.Unlock()
	if gotHookCount < 4 || !gotKillHook || !gotFlagHook || !gotKRLHook || !gotHostKeyHook {
		t.Fatalf("expected HMAC-verified webhooks for kill, flagged command, KRL revoke, and host-key refusal, got count=%d actions=%+v", gotHookCount, hookActions)
	}

	// 11. Online SQLite WAL hot backup + full DR restore-check (schema, HMAC chain, AES-GCM vault/CA, recordings SHA-256).
	backupFile := filepath.Join(tmpDir, "dr-backup.db")
	if code := runBackup([]string{"--db", dbPath, "--out", backupFile, "--json"}); code != 0 {
		t.Fatalf("online backup failed with exit code %d", code)
	}
	if code := runRestoreCheck([]string{"--db", backupFile, "--recordings-dir", recDir, "--require-vault-key", "--json"}); code != 0 {
		t.Fatalf("DR restore-check failed with exit code %d", code)
	}
	if code := runDBStats([]string{"--db", backupFile, "--json"}); code != 0 {
		t.Fatalf("db-stats on hot backup failed with exit code %d", code)
	}
}
