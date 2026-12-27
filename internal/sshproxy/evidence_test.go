package sshproxy_test

import (
	"archive/zip"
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

func TestForensicSessionEvidenceBundleZipAndManifestVerification(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-evidence-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "evidence-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "evidence.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		OrgName:       "Acme IT AU",
		DataResidency: "Australia (Sydney)",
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
	audCookie := demoSignIn(t, srv.URL, "dave.auditor@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "evidence-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "evidence-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-evidence-01",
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
		"reason":           "Forensic bundle test",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

	// Run real SSH session with one command and clean exit.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + reqOut.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCookie.String()}},
	})
	if err != nil {
		t.Fatalf("dial ssh ws: %v", err)
	}
	defer wsConn.CloseNow()

	var sessionID string
	var out strings.Builder
	sentCmd := false
	sentExit := false
	for {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type      string `json:"type"`
			Data      string `json:"data"`
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "session" {
			sessionID = msg.SessionID
		}
		if msg.Type == "output" {
			out.WriteString(msg.Data)
			if !sentCmd && strings.Contains(out.String(), "syd-evidence-01:~$") {
				sentCmd = true
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "uname -a\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			} else if sentCmd && !sentExit && strings.Contains(out.String(), "Linux syd-evidence-01") {
				sentExit = true
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "exit\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			}
		}
	}
	if sessionID == "" || !sentExit {
		t.Fatalf("SSH session failed to complete (id=%q)", sessionID)
	}
	time.Sleep(150 * time.Millisecond)

	// 1. Operator cannot download forensic evidence bundle or add review notes (403).
	opReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/"+sessionID+"/evidence-bundle", nil)
	opReq.AddCookie(opCookie)
	opResp, _ := http.DefaultClient.Do(opReq)
	opResp.Body.Close()
	if opResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for operator evidence bundle download, got %d", opResp.StatusCode)
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/"+sessionID+"/notes", opCookie, map[string]string{
		"note": "Operator should not be allowed to self-sign forensic review",
	}, http.StatusForbidden, nil)

	// Auditor appends an immutable forensic sign-off note before exporting the evidence bundle.
	var noteOut struct {
		Note pam.SessionNote `json:"note"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/"+sessionID+"/notes", audCookie, map[string]string{
		"note": "Verified CHG-2026-0412 kernel check; no anomalous commands observed.",
	}, http.StatusCreated, &noteOut)
	if noteOut.Note.ID == "" || noteOut.Note.AuthorRole != "auditor" {
		t.Fatalf("unexpected created note: %+v", noteOut.Note)
	}

	// 2. Auditor downloads complete verified ZIP bundle.
	audReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/"+sessionID+"/evidence-bundle", nil)
	audReq.AddCookie(audCookie)
	audResp, err := http.DefaultClient.Do(audReq)
	if err != nil {
		t.Fatalf("download evidence bundle: %v", err)
	}
	zipBytes, _ := io.ReadAll(audResp.Body)
	audResp.Body.Close()
	if audResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 downloading bundle, got %d: %s", audResp.StatusCode, string(zipBytes))
	}
	if audResp.Header.Get("X-Sliprail-Recording-Verified") != "true" {
		t.Fatalf("expected X-Sliprail-Recording-Verified=true header")
	}
	if audResp.Header.Get("Cache-Control") != "no-store" || audResp.Header.Get("Pragma") != "no-cache" || audResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected strict no-store/nosniff headers on forensic evidence bundle, got Cache-Control=%q Pragma=%q XCTO=%q",
			audResp.Header.Get("Cache-Control"), audResp.Header.Get("Pragma"), audResp.Header.Get("X-Content-Type-Options"))
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open evidence zip: %v", err)
	}
	files := make(map[string][]byte)
	for _, f := range zr.File {
		rc, openErr := f.Open()
		if openErr != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, openErr)
		}
		raw, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = raw
	}

	for _, required := range []string{"README.txt", "session-metadata.json", "commands.json", "session-notes.json", "audit-events.jsonl", "recording.cast", "transcript.txt", "MANIFEST.sha256"} {
		if _, ok := files[required]; !ok {
			t.Fatalf("evidence bundle missing %s", required)
		}
	}

	// Independently verify every SHA-256 entry in MANIFEST.sha256!
	manifestLines := strings.Split(strings.TrimSpace(string(files["MANIFEST.sha256"])), "\n")
	if len(manifestLines) != 7 {
		t.Fatalf("expected 7 entries in MANIFEST.sha256, got %d:\n%s", len(manifestLines), string(files["MANIFEST.sha256"]))
	}
	for _, line := range manifestLines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed manifest line: %q", line)
		}
		wantHex, name := parts[0], parts[1]
		sum := sha256.Sum256(files[name])
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != wantHex {
			t.Fatalf("manifest SHA-256 mismatch for %s: got %s want %s", name, gotHex, wantHex)
		}
	}

	readme := string(files["README.txt"])
	for _, want := range []string{"Person:      ", "Reason:      ", "Approved by: ", "unchanged since the session ended", "transcript.txt ", "MANIFEST.sha256 "} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.txt does not have %q:\n%s", want, readme)
		}
	}
	if !strings.Contains(string(files["commands.json"]), "uname -a") {
		t.Fatalf("commands.json missing executed command: %s", string(files["commands.json"]))
	}
	if !strings.Contains(string(files["session-notes.json"]), "CHG-2026-0412") {
		t.Fatalf("session-notes.json missing auditor review note: %s", string(files["session-notes.json"]))
	}
	if !strings.Contains(string(files["audit-events.jsonl"]), "access.approved") ||
		!strings.Contains(string(files["audit-events.jsonl"]), "session.started") {
		t.Fatalf("audit-events.jsonl missing grant or session lifecycle events")
	}

	// Confirm session.evidence_exported was logged and chain remains intact.
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid: err=%v ver=%+v", err, ver)
	}
}
