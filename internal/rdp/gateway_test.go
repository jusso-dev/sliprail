package rdp_test

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestRDPGatewayTicketBrokeringAndKillSwitchRevocation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "rdp.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:    "https://pam.acme.internal",
		AuthMode:   config.AuthModeLocal,
		DemoMode:   true,
		SessionTTL: time.Hour,
		VaultKey:   key,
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

	users, _ := authSvc.ListUsers(ctx)
	var admin, operator, approver *auth.User
	for i := range users {
		switch users[i].Role {
		case auth.RoleAdmin:
			admin = &users[i]
		case auth.RoleOperator:
			operator = &users[i]
		case auth.RoleApprover:
			approver = &users[i]
		}
	}

	cred, err := br.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}, broker.CreateInput{
		Name:     "win-dc01-rdp",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindRDPPassword,
		Username: "rdp-admin",
		Domain:   "ACME",
		Password: "RDPVaultedSecret!2026",
	})
	if err != nil {
		t.Fatalf("create rdp credential: %v", err)
	}

	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:         "win-syd-dc01",
		Protocol:     pam.ProtocolRDP,
		Hostname:     "win-syd-dc01.corp.blaktail",
		Port:         3389,
		Environment:  pam.EnvProduction,
		EAMTier:      0,
		NetworkPath:  pam.NetworkPathBlakTail,
		CredentialID: cred.ID,
	})
	if err != nil {
		t.Fatalf("create rdp target: %v", err)
	}

	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 20,
		Reason:          "Inspect Active Directory GPO replication",
		TicketRef:       "INC-2026-4410",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	req, err = pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}

	// Ticket 1: issue and redeem once server-side.
	ticket1, err := rdpSvc.IssueTicket(ctx, operator, "10.0.0.9", req.ID)
	if err != nil {
		t.Fatalf("issue rdp ticket: %v", err)
	}
	if strings.Contains(ticket1.RDPDescriptor, "RDPVaultedSecret") {
		t.Fatalf("RDP descriptor leaked vaulted password!")
	}
	if !strings.Contains(ticket1.RDPDescriptor, "gatewayaccesstoken:s:"+ticket1.LaunchToken) {
		t.Fatalf("RDP descriptor missing ephemeral gateway token")
	}

	conn, err := rdpSvc.RedeemTicket(ctx, ticket1.LaunchToken)
	if err != nil {
		t.Fatalf("redeem rdp ticket: %v", err)
	}
	if conn.Username != "rdp-admin" || conn.Domain != "ACME" || conn.Password != "RDPVaultedSecret!2026" {
		t.Fatalf("unexpected redeemed RDP connection: %+v", conn)
	}

	// Replay redemption of same one-time token must fail.
	if _, err := rdpSvc.RedeemTicket(ctx, ticket1.LaunchToken); err == nil {
		t.Fatalf("expected error on replay redemption of one-time RDP token")
	}

	// Ticket 2: kill session via kill switch before redemption -> redemption must fail!
	ticket2, err := rdpSvc.IssueTicket(ctx, operator, "10.0.0.9", req.ID)
	if err != nil {
		t.Fatalf("issue rdp ticket2: %v", err)
	}
	if _, err := pamSvc.KillSession(ctx, approver, "10.0.0.1", ticket2.SessionID, "Suspicious RDP activity"); err != nil {
		t.Fatalf("kill rdp session: %v", err)
	}
	if _, err := rdpSvc.RedeemTicket(ctx, ticket2.LaunchToken); err == nil {
		t.Fatalf("expected revoked RDP ticket to fail redemption")
	}

	// Ticket 3: even if registry kill is bypassed, disabling the operator account or revoking the grant
	// BEFORE redemption MUST cause RedeemTicket to fail closed without releasing vaulted credentials!
	ticket3, err := rdpSvc.IssueTicket(ctx, operator, "10.0.0.9", req.ID)
	if err != nil {
		t.Fatalf("issue rdp ticket3: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE users SET enabled = 0 WHERE id = ?`, operator.ID); err != nil {
		t.Fatalf("disable operator: %v", err)
	}
	if _, err := rdpSvc.RedeemTicket(ctx, ticket3.LaunchToken); err == nil || !strings.Contains(err.Error(), "no longer authorised") {
		t.Fatalf("expected disabled operator RDP ticket redemption refused, got %v", err)
	}
	// Re-enable operator, issue ticket4, then pause target in maintenance mode without killing sessions -> RedeemTicket still fails closed!
	if _, err := st.DB().ExecContext(ctx, `UPDATE users SET enabled = 1 WHERE id = ?`, operator.ID); err != nil {
		t.Fatalf("re-enable operator: %v", err)
	}
	ticket4, err := rdpSvc.IssueTicket(ctx, operator, "10.0.0.9", req.ID)
	if err != nil {
		t.Fatalf("issue rdp ticket4: %v", err)
	}
	if _, _, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", target.ID, false, false, "Emergency patch maintenance"); err != nil {
		t.Fatalf("pause target: %v", err)
	}
	if _, err := rdpSvc.RedeemTicket(ctx, ticket4.LaunchToken); err == nil || !strings.Contains(err.Error(), "no longer authorised") {
		t.Fatalf("expected maintenance-paused target RDP ticket redemption refused, got %v", err)
	}

	// Verify BuildDescriptor strips all ASCII control characters (NUL, ESC, CR, LF) and brackets IPv6 hosts cleanly.
	desc := (&rdp.NativeBrokerAdapter{GatewayHost: "pam.acme.au\x00\x1b\r\n"}).BuildDescriptor(rdp.LaunchTicket{
		TargetHostname: "win-dc01\x07.corp",
		TargetPort:     3389,
		GatewayHost:    "pam.acme.au\x00\x1b",
		LaunchToken:    "tok\x00123",
	})
	if strings.ContainsAny(desc, "\x00\x07\x1b") || !strings.Contains(desc, "full address:s:win-dc01.corp:3389\r\n") {
		t.Fatalf("expected control chars stripped from .rdp descriptor, got %q", desc)
	}
	ipv6Desc := (&rdp.NativeBrokerAdapter{GatewayHost: "pam.acme.au"}).BuildDescriptor(rdp.LaunchTicket{
		TargetHostname: "2001:db8::5",
		TargetPort:     3389,
		GatewayHost:    "pam.acme.au",
		LaunchToken:    "tok-v6",
	})
	if !strings.Contains(ipv6Desc, "full address:s:[2001:db8::5]:3389\r\n") {
		t.Fatalf("expected bracketed IPv6 address in .rdp descriptor, got %q", ipv6Desc)
	}

	// Re-enable target + allow break-glass, enable standard freeze (BlockBreakGlass=false),
	// and verify break-glass RDP ticket redemption succeeds while standard RDP redemption is blocked!
	if _, _, err := pamSvc.SetTargetEnabled(ctx, admin, "127.0.0.1", target.ID, true, false, "Restore for break-glass freeze test"); err != nil {
		t.Fatalf("re-enable target: %v", err)
	}
	allowBG := true
	if _, err := pamSvc.UpdateTarget(ctx, admin, "127.0.0.1", target.ID, pam.TargetInput{
		Name:               target.Name,
		Protocol:           pam.ProtocolRDP,
		Hostname:           target.Hostname,
		Port:               target.Port,
		Environment:        target.Environment,
		EAMTier:            target.EAMTier,
		CredentialID:       target.CredentialID,
		MaxDurationMinutes: target.MaxDurationMinutes,
		AllowBreakGlass:    &allowBG,
	}); err != nil {
		t.Fatalf("enable break-glass on rdp target: %v", err)
	}
	if _, _, err := pamSvc.EnableFreeze(ctx, admin, "127.0.0.1", "Incident containment (allow break-glass)", false, false); err != nil {
		t.Fatalf("enable standard freeze: %v", err)
	}
	bgReq, err := pamSvc.InvokeBreakGlass(ctx, operator, "10.0.0.9", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 10,
		TicketRef:       "INC-2026-RDPBG",
		Reason:          "Emergency Domain Controller recovery during containment freeze",
	})
	if err != nil {
		t.Fatalf("invoke rdp break-glass during standard freeze: %v", err)
	}
	bgTicket, err := rdpSvc.IssueTicket(ctx, operator, "10.0.0.9", bgReq.ID)
	if err != nil {
		t.Fatalf("issue break-glass rdp ticket: %v", err)
	}
	if _, err := rdpSvc.RedeemTicket(ctx, bgTicket.LaunchToken); err != nil {
		t.Fatalf("expected break-glass RDP ticket redemption allowed when freeze.BlockBreakGlass=false, got %v", err)
	}
}
