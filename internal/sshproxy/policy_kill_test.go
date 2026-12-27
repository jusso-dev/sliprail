package sshproxy_test

import (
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

func TestCustomCommandPolicyPreExecutionInterceptAndAutoKillE2E(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-policy-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "policy-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "policy.db"))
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

	// 1. Operator cannot create custom policies (403); invalid regex rejected (400).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/policies/commands", opCookie, map[string]any{
		"name":    "op-rule",
		"pattern": "drop",
		"action":  "kill",
		"reason":  "denied",
	}, http.StatusForbidden, nil)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/policies/commands", adminCookie, map[string]any{
		"name":    "bad-regex",
		"pattern": "[unclosed",
		"action":  "kill",
		"reason":  "invalid regex",
	}, http.StatusBadRequest, nil)

	// 2. Admin creates a Tier 0..1 pre-execution auto-kill guardrail rule.
	var polOut struct {
		Policy pam.CommandPolicy `json:"policy"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/policies/commands", adminCookie, map[string]any{
		"name":         "block-drop-database",
		"pattern":      `(?i)drop\s+database`,
		"action":       "kill",
		"reason":       "Destructive DROP DATABASE commands are forbidden on Tier 0 and Tier 1 hosts",
		"max_eam_tier": 1,
	}, http.StatusCreated, &polOut)

	// Verify unit-level EAM tier scoping: Tier 2 must NOT be killed by max_eam_tier=1 rule.
	flaggedT2, killT2, _, _ := sshproxy.EvaluateCommandPolicyWithCustom("echo DROP DATABASE prod", false, 2, []pam.CommandPolicy{polOut.Policy})
	if flaggedT2 || killT2 {
		t.Fatalf("expected Tier 2 target to ignore max_eam_tier=1 rule, got flagged=%v kill=%v", flaggedT2, killT2)
	}

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "policy-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "policy-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-policy-01",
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
		"reason":           "Verify pre-execution command auto-kill guardrail",
	}, http.StatusCreated, &reqOut)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{"note": "OK"}, http.StatusOK, nil)

	// 3. Open live SSH session: normal command runs, forbidden command is intercepted BEFORE execution and kills session!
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
	var output strings.Builder
	sentWhoami := false
	sentForbidden := false
	sawTerminatedKilled := false

	for {
		_, data, rErr := wsConn.Read(wsCtx)
		if rErr != nil {
			break
		}
		var msg struct {
			Type      string `json:"type"`
			Data      string `json:"data"`
			SessionID string `json:"session_id"`
			Status    string `json:"status"`
			Reason    string `json:"reason"`
		}
		_ = json.Unmarshal(data, &msg)
		switch msg.Type {
		case "session":
			sessionID = msg.SessionID
		case "terminated":
			if msg.Status == "killed" && strings.Contains(msg.Reason, "block-drop-database") {
				sawTerminatedKilled = true
			}
		case "output":
			output.WriteString(msg.Data)
			if !sentWhoami && strings.Contains(output.String(), "syd-policy-01:~$") {
				sentWhoami = true
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "whoami\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			} else if sentWhoami && !sentForbidden && strings.Contains(output.String(), "\r\nopsadmin\r\n") {
				sentForbidden = true
				// Sending forbidden command with \r: gateway must intercept BEFORE sending \r to sshd!
				p, _ := json.Marshal(map[string]string{"type": "input", "data": "echo DROP DATABASE prod_sentinel_marker\r"})
				_ = wsConn.Write(wsCtx, websocket.MessageText, p)
			}
		}
	}

	if !sawTerminatedKilled {
		t.Fatalf("expected session auto-killed by block-drop-database policy; output=%q", output.String())
	}
	// The shell shows the keys as they are typed. The command must not have run, which would show its output too.
	if strings.Contains(output.String(), "\r\nDROP DATABASE prod_sentinel_marker") {
		t.Fatalf("forbidden command reached remote shell instead of being intercepted pre-execution! output=%q", output.String())
	}

	time.Sleep(150 * time.Millisecond)
	ses, err := pamSvc.GetSession(ctx, sessionID)
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if ses.Status != pam.SessionKilled || ses.TerminatedBy != "system:policy" {
		t.Fatalf("expected status=killed terminated_by=system:policy, got status=%s by=%q", ses.Status, ses.TerminatedBy)
	}

	evts, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.policy_killed", Limit: 10}, false)
	if len(evts) != 1 || evts[0].Severity != "critical" {
		t.Fatalf("expected 1 critical session.policy_killed audit event, got %+v", evts)
	}

	// Clean up policy via DELETE and verify unbroken audit chain.
	httpJSON(t, http.MethodDelete, srv.URL+"/api/v1/policies/commands/"+polOut.Policy.ID, adminCookie, nil, http.StatusOK, nil)
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after policy auto-kill E2E: err=%v ver=%+v", err, ver)
	}
}
