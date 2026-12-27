package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func setupTestServer(t *testing.T) (*api.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:           "http://localhost:8080",
		OrgName:           "Acme IT Test Org",
		DataResidency:     "Australia (Sydney)",
		AuthMode:          config.AuthModeLocal,
		DemoMode:          true,
		AllowSelfApproval: false,
		SessionTTL:        time.Hour,
		VaultKey:          key,
	}
	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	if err := authSvc.SeedDemoUsers(context.Background()); err != nil {
		t.Fatalf("seed demo users: %v", err)
	}
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, cfg.AllowSelfApproval, key)
	registry := sshproxy.NewSessionRegistry()
	sshGateway := sshproxy.NewGateway(cfg, auditLog, br, pamSvc, registry)
	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)
	srv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, sshGateway.RegisterRoutes, compSvc.RegisterRoutes)
	return srv, st
}

func loginDemo(t *testing.T, srv *api.Server, email string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"email": email})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/demo", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("demo login %s failed (%d): %s", email, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("missing session cookie for %s", email)
	return nil
}

func doJSON(t *testing.T, srv *api.Server, method, path string, cookie *http.Cookie, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if payload != nil {
		_ = json.NewEncoder(&buf).Encode(payload)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestJITWorkflowSeparationOfDutiesExpiryAndAuditExport(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCookie := loginDemo(t, srv, "carol.admin@acme.demo")
	operatorCookie := loginDemo(t, srv, "alice.operator@acme.demo")
	approverCookie := loginDemo(t, srv, "bob.approver@acme.demo")
	auditorCookie := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. Admin creates a vaulted SSH password credential.
	credRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials", adminCookie, map[string]any{
		"name":     "syd-bastion-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "SuperSecretVaultPassword!1",
	})
	if credRec.Code != http.StatusCreated {
		t.Fatalf("create credential failed (%d): %s", credRec.Code, credRec.Body.String())
	}
	if strings.Contains(credRec.Body.String(), "SuperSecretVaultPassword") {
		t.Fatalf("credential creation response leaked password")
	}
	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &credOut)

	// 2. Admin creates a Tier 0 SSH target over BlakTail (automatically requires approval & ticket).
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCookie, map[string]any{
		"name":                 "prod-ad-bastion-syd",
		"protocol":             "ssh",
		"hostname":             "bastion.syd.blaktail",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             0,
		"network_path":         "blaktail",
		"blaktail_node":        "node-syd-bastion-01",
		"blaktail_tags":        []string{"tier0", "syd-dc"},
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 30,
	})
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create target failed (%d): %s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)
	if !tgtOut.Target.RequireApproval || !tgtOut.Target.RequireTicket {
		t.Fatalf("expected Tier 0 production target to require approval and ticket")
	}

	// 3. Operator cannot create targets (RBAC 403).
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/targets", operatorCookie, map[string]any{
		"name": "rogue", "protocol": "ssh", "hostname": "1.2.3.4",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator creating target, got %d", r.Code)
	}

	// 4. Operator requests access without ticket -> rejected (400).
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/requests", operatorCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Urgent firewall check",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Tier 0 ticket_ref is omitted, got %d", r.Code)
	}

	// 5. Operator submits valid JIT request with ticket reference.
	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", operatorCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Apply emergency SSHD security patch",
		"ticket_ref":       "CHG-2026-0412",
	})
	if reqRec.Code != http.StatusCreated {
		t.Fatalf("create request failed (%d): %s", reqRec.Code, reqRec.Body.String())
	}
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)
	if reqOut.Request.Status != pam.RequestPending {
		t.Fatalf("expected pending status, got %s", reqOut.Request.Status)
	}

	// 6. Separation of duties: Approver submits own request and tries to self-approve -> 403.
	selfReqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", approverCookie, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 10,
		"reason":           "Self-approval test check",
		"ticket_ref":       "CHG-2026-0413",
	})
	var selfReqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(selfReqRec.Body.Bytes(), &selfReqOut)
	if r := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+selfReqOut.Request.ID+"/approve", approverCookie, map[string]any{
		"note": "trying to approve myself",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for self-approval, got %d: %s", r.Code, r.Body.String())
	}

	// 7. Approver approves Alice's request -> 200 approved with expiry timestamp.
	appRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", approverCookie, map[string]any{
		"note": "Approved for CHG-2026-0412 window",
	})
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve request failed (%d): %s", appRec.Code, appRec.Body.String())
	}
	var appOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(appRec.Body.Bytes(), &appOut)
	if appOut.Request.Status != pam.RequestApproved || appOut.Request.ExpiresAt == "" {
		t.Fatalf("expected approved request with expiry, got %+v", appOut.Request)
	}

	// 8. Simulate expiry by setting expires_at in the past and running reaper.
	past := store.FormatTime(time.Now().UTC().Add(-1 * time.Minute))
	if _, err := st.DB().Exec(`UPDATE access_requests SET expires_at = ? WHERE id = ?`, past, reqOut.Request.ID); err != nil {
		t.Fatalf("backdate expires_at: %v", err)
	}
	expGrants, _, err := srv.PAM.ExpireStaleGrants(context.Background())
	if err != nil || expGrants != 1 {
		t.Fatalf("expected 1 expired grant, got %d (err=%v)", expGrants, err)
	}
	afterExp, _ := srv.PAM.GetRequest(context.Background(), reqOut.Request.ID)
	if afterExp.Status != pam.RequestExpired {
		t.Fatalf("expected expired status, got %s", afterExp.Status)
	}

	// 9. Kubernetes target stub + CLI ticket issuance.
	k8sRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-aks-prod",
		"protocol":             "kubernetes",
		"hostname":             "syd-aks.australiasoutheast.azmk8s.io",
		"port":                 443,
		"environment":          "production",
		"eam_tier":             1,
		"require_approval":     false,
		"max_duration_minutes": 30,
		"metadata":             map[string]string{"namespace": "payments", "impersonate_group": "syd-k8s-ops"},
	})
	var k8sTgt struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(k8sRec.Body.Bytes(), &k8sTgt)

	k8sGrantRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", operatorCookie, map[string]any{
		"target_id":        k8sTgt.Target.ID,
		"duration_minutes": 15,
		"reason":           "Inspect crashed payments pods",
	})
	var k8sGrant struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(k8sGrantRec.Body.Bytes(), &k8sGrant)

	ticketRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+k8sGrant.Request.ID+"/cli-ticket", operatorCookie, nil)
	if ticketRec.Code != http.StatusOK {
		t.Fatalf("issue cli ticket failed (%d): %s", ticketRec.Code, ticketRec.Body.String())
	}
	if !strings.Contains(ticketRec.Body.String(), "kubectl --server=https://syd-aks") {
		t.Fatalf("expected kubectl command in CLI ticket response: %s", ticketRec.Body.String())
	}

	// 10. Auditor verifies hash chain and exports JSONL & CEF.
	verRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/verify", auditorCookie, nil)
	if verRec.Code != http.StatusOK {
		t.Fatalf("audit verify failed (%d): %s", verRec.Code, verRec.Body.String())
	}
	var verOut struct {
		Verification audit.VerificationResult `json:"verification"`
	}
	_ = json.Unmarshal(verRec.Body.Bytes(), &verOut)
	if !verOut.Verification.Valid || verOut.Verification.TotalEvents < 10 {
		t.Fatalf("expected valid audit chain with >=10 events, got %+v", verOut.Verification)
	}

	cefRec := doJSON(t, srv, http.MethodGet, "/api/v1/audit/export?format=cef", auditorCookie, nil)
	if cefRec.Code != http.StatusOK || !strings.Contains(cefRec.Body.String(), "CEF:0|Sliprail|Sliprail|") {
		t.Fatalf("expected CEF export, got %d: %s", cefRec.Code, cefRec.Body.String())
	}
}
