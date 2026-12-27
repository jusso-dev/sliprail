package rdp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestDeriveRDPSigningKeySeparatesFromVaultKey(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, 32)
	derived := deriveRDPSigningKey(master)
	if len(derived) != 32 {
		t.Fatalf("expected 32-byte derived signing key, got %d", len(derived))
	}
	if bytes.Equal(derived, master) {
		t.Fatalf("RDP signing key must be domain-separated from raw VaultKey")
	}
	if !bytes.Equal(derived, deriveRDPSigningKey(master)) {
		t.Fatalf("deriveRDPSigningKey must be deterministic for the same VaultKey")
	}
}

func TestHandleInternalRedeemRateLimitingAndSIEMDegradedRedemptionBlock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "rdp-hardening.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	vaultKey := bytes.Repeat([]byte{0x33}, 32)
	cfg := &config.Config{
		BaseURL:           "https://pam.acme.au",
		AuthMode:          config.AuthModeLocal,
		SessionTTL:        time.Hour,
		VaultKey:          vaultKey,
		RDPGatewaySecret:  "top-secret-gateway-key-2026",
		AuditSinkRequired: true,
	}
	auditLog := audit.NewLogger(st, nil)
	cipher, err := vault.NewCipher(vaultKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	credBroker := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, vaultKey)
	reg := sshproxy.NewSessionRegistry()

	svc := NewService(cfg, auditLog, credBroker, pamSvc, reg, nil)
	if bytes.Equal(svc.signingKey, cfg.VaultKey) {
		t.Fatalf("NewService must store derived signing key, not raw VaultKey")
	}

	// 1. 10 invalid X-Sliprail-Gateway-Secret attempts from the same IP trigger HTTP 429 + Retry-After.
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rdp/internal/redeem", strings.NewReader(`{"launch_token":"slp_rdp_nope"}`))
		req.RemoteAddr = "198.51.100.44:50000"
		req.Header.Set("X-Sliprail-Gateway-Secret", "wrong-secret")
		rec := httptest.NewRecorder()
		svc.handleInternalRedeem(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	throttledReq := httptest.NewRequest(http.MethodPost, "/api/v1/rdp/internal/redeem", strings.NewReader(`{"launch_token":"slp_rdp_nope"}`))
	throttledReq.RemoteAddr = "198.51.100.44:50001"
	throttledReq.Header.Set("X-Sliprail-Gateway-Secret", "wrong-secret")
	throttledRec := httptest.NewRecorder()
	svc.handleInternalRedeem(throttledRec, throttledReq)
	if throttledRec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt: expected 429 Too Many Requests, got %d", throttledRec.Code)
	}
	if throttledRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// A different IP with the right secret is unaffected and proceeds past secret auth to token check (409).
	okSecretReq := httptest.NewRequest(http.MethodPost, "/api/v1/rdp/internal/redeem", strings.NewReader(`{"launch_token":"slp_rdp_unknown"}`))
	okSecretReq.RemoteAddr = "198.51.100.99:50002"
	okSecretReq.Header.Set("X-Sliprail-Gateway-Secret", cfg.RDPGatewaySecret)
	okSecretRec := httptest.NewRecorder()
	svc.handleInternalRedeem(okSecretRec, okSecretReq)
	if okSecretRec.Code != http.StatusConflict {
		t.Fatalf("expected valid secret + unknown token to return 409, got %d", okSecretRec.Code)
	}

	// 2. If the required SIEM audit sink degrades AFTER ticket issuance, RedeemTicket must fail closed.
	authSvc := auth.NewService(st, cfg, auditLog)
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "quokka-billabong-teapot")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	op, err := authSvc.CreateLocalUser(ctx, "op@acme.au", "Operator", auth.RoleOperator, "quokka-harbour-teapot")
	if err != nil {
		t.Fatalf("create op: %v", err)
	}
	cred, err := credBroker.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: string(admin.Role)}, broker.CreateInput{
		Name:     "win-rdp-cred",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindRDPPassword,
		Username: "rdpadmin",
		Password: "RDPPassword!2026",
	})
	if err != nil {
		t.Fatalf("create cred: %v", err)
	}
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "win-syd-test",
		Protocol:           pam.ProtocolRDP,
		Hostname:           "10.0.0.10",
		Port:               3389,
		Environment:        "production",
		EAMTier:            1,
		CredentialID:       cred.ID,
		MaxDurationMinutes: 30,
	})
	if err != nil {
		t.Fatalf("create rdp target: %v", err)
	}
	reqObj, err := pamSvc.CreateRequest(ctx, op, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Verify SIEM degradation block on RDP redeem",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	if _, err := pamSvc.ApproveRequest(ctx, admin, "127.0.0.1", reqObj.ID, "ok"); err != nil {
		t.Fatalf("approve request: %v", err)
	}
	// Issue ticket while no sink is degraded yet.
	ticket, err := svc.IssueTicket(ctx, op, "10.0.0.5", reqObj.ID)
	if err != nil {
		t.Fatalf("IssueTicket: %v", err)
	}

	// Attach a failing SIEM sink and trigger a delivery failure so auditLog.IsSinkDegraded() becomes true.
	badSink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSink.Close()
	sink := audit.NewHTTPSink(audit.SinkConfig{
		Endpoint:        badSink.URL,
		Format:          "jsonl",
		Required:        true,
		FlushInterval:   20 * time.Millisecond,
		MaxBatchSize:    1,
		ShutdownTimeout: time.Second,
		HTTPClient:      badSink.Client(),
	})
	defer sink.Close()
	auditLog.SetSink(sink)
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "test.trigger_degraded", Outcome: "success"})

	deadline := time.Now().Add(3 * time.Second)
	for !auditLog.IsSinkDegraded() && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if !auditLog.IsSinkDegraded() {
		t.Fatalf("expected audit sink to report degraded state after HTTP 500")
	}

	if _, err := svc.RedeemTicket(ctx, ticket.LaunchToken); err == nil || !strings.Contains(err.Error(), "SIEM audit sink is degraded") {
		t.Fatalf("expected RedeemTicket blocked when required SIEM sink degrades after issuance, got %v", err)
	}
}
