package sshproxy_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestCommandPolicySimulatorEndpointAndDraftRules(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "sim.db"))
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
		DBPath:        filepath.Join(tmpDir, "sim.db"),
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	cipher, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes)

	_, opTok, _, _ := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")
	adminUser, adminTok, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")

	// Save one Tier-0-only custom kill policy.
	tierZero := 0
	_, err = pamSvc.CreateCommandPolicy(ctx, adminUser, "127.0.0.1", pam.CreateCommandPolicyInput{
		Name:       "block-drop-db",
		Pattern:    `(?i)\bdrop\s+database\b`,
		Action:     pam.PolicyActionKill,
		Reason:     "Destructive database drop prohibited on Tier 0",
		MaxEAMTier: &tierZero,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	callSim := func(tok string, body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/policies/commands/test", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: tok})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Operator must be denied (403).
	if rec := callSim(opTok, map[string]any{"command": "ls -la", "eam_tier": 0}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator simulation, got %d", rec.Code)
	}

	// 2. Benign command -> allow with 0 matches.
	rec := callSim(adminTok, map[string]any{"command": "systemctl status nginx", "eam_tier": 0})
	if rec.Code != http.StatusOK {
		t.Fatalf("benign simulation failed: %d %s", rec.Code, rec.Body.String())
	}
	var simResp struct {
		Simulation sshproxy.PolicySimulationResult `json:"simulation"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Simulation.EffectiveAction != "allow" || len(simResp.Simulation.Matches) != 0 {
		t.Fatalf("expected allow/0 matches, got %+v", simResp.Simulation)
	}

	// 3. Built-in Essential Eight rule -> alert on any tier.
	rec = callSim(adminTok, map[string]any{"command": "cat /etc/shadow", "eam_tier": 2})
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Simulation.EffectiveAction != "alert" || simResp.Simulation.KillSession || len(simResp.Simulation.Matches) != 1 || simResp.Simulation.Matches[0].Source != "builtin" {
		t.Fatalf("expected builtin alert match, got %+v", simResp.Simulation)
	}

	// 4. Saved Tier-0 kill policy triggers kill on Tier 0, but allows on Tier 2!
	rec = callSim(adminTok, map[string]any{"command": `psql -c "DROP DATABASE prod"`, "eam_tier": 0})
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Simulation.EffectiveAction != "kill" || !simResp.Simulation.KillSession || len(simResp.Simulation.Matches) != 1 || simResp.Simulation.Matches[0].Source != "custom" {
		t.Fatalf("expected custom Tier 0 kill match, got %+v", simResp.Simulation)
	}
	rec = callSim(adminTok, map[string]any{"command": `psql -c "DROP DATABASE dev"`, "eam_tier": 2})
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Simulation.EffectiveAction != "allow" {
		t.Fatalf("expected Tier-0 rule not to fire on Tier 2, got %+v", simResp.Simulation)
	}

	// 5. Draft rule dry-run works BEFORE saving, and invalid RE2 syntax returns 400.
	rec = callSim(adminTok, map[string]any{
		"command":            "kubectl delete namespace prod",
		"eam_tier":           1,
		"draft_name":         "no-delete-ns",
		"draft_pattern":      `(?i)\bkubectl\s+delete\s+namespace\b`,
		"draft_action":       "kill",
		"draft_max_eam_tier": 1,
		"draft_reason":       "Namespace deletion blocked in draft",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("draft simulation failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &simResp)
	if simResp.Simulation.EffectiveAction != "kill" || len(simResp.Simulation.Matches) != 1 || simResp.Simulation.Matches[0].Source != "draft" {
		t.Fatalf("expected draft kill match, got %+v", simResp.Simulation)
	}

	badRec := callSim(adminTok, map[string]any{
		"command":       "ls",
		"eam_tier":      0,
		"draft_pattern": "(?P<unclosed",
	})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid draft RE2 regex, got %d", badRec.Code)
	}
}
