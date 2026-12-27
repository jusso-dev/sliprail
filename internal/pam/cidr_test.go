package pam_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestNormaliseAndEvaluateAllowedCIDRs(t *testing.T) {
	canon, err := pam.NormaliseAllowedCIDRs("10.20.1.99/24, 100.64.0.10, 10.20.1.0/24; 2001:db8:abcd::1/64")
	if err != nil {
		t.Fatalf("normalise cidrs: %v", err)
	}
	want := "10.20.1.0/24, 100.64.0.10/32, 2001:db8:abcd::/64"
	if canon != want {
		t.Fatalf("got %q want %q", canon, want)
	}

	if _, err := pam.NormaliseAllowedCIDRs("not-an-ip/24"); err == nil {
		t.Fatalf("expected invalid CIDR to fail validation")
	}

	tgt := pam.Target{Name: "syd-tier0-db", AllowedCIDRs: canon}
	for _, allowedIP := range []string{"10.20.1.42", "10.20.1.42:54321", "::ffff:10.20.1.5", "100.64.0.10", "2001:db8:abcd::cafe", "[2001:db8:abcd::1]:443"} {
		if ok, msg := pam.CheckSourceIPAllowed(tgt, allowedIP); !ok {
			t.Fatalf("expected %s to be allowed, got denial: %s", allowedIP, msg)
		}
	}
	for _, blockedIP := range []string{"203.0.113.55", "10.20.2.1", "100.64.0.11", "", "invalid"} {
		if ok, _ := pam.CheckSourceIPAllowed(tgt, blockedIP); ok {
			t.Fatalf("expected %q to be denied against %s", blockedIP, canon)
		}
	}

	// IPv4-mapped IPv6 CIDR prefixes must normalise to IPv4 and match IPv4 clients cleanly.
	mappedCanon, err := pam.NormaliseAllowedCIDRs("::ffff:10.30.0.0/112, ::ffff:192.0.2.9/128")
	if err != nil {
		t.Fatalf("normalise mapped ipv6 cidrs: %v", err)
	}
	if mappedCanon != "10.30.0.0/16, 192.0.2.9/32" {
		t.Fatalf("expected unmapped IPv4 prefixes, got %q", mappedCanon)
	}
	mappedTgt := pam.Target{Name: "syd-mapped", AllowedCIDRs: "::ffff:10.30.0.0/112, 198.51.100.4"}
	for _, allowed := range []string{"10.30.42.1", "::ffff:10.30.42.1", "198.51.100.4"} {
		if ok, reason := pam.CheckSourceIPAllowed(mappedTgt, allowed); !ok {
			t.Fatalf("expected %s to match mapped/bare allowlist, got %s", allowed, reason)
		}
	}
	if ok, _ := pam.CheckSourceIPAllowed(mappedTgt, "10.31.0.1"); ok {
		t.Fatalf("expected 10.31.0.1 denied outside mapped /112")
	}
	if _, err := pam.NormaliseAllowedCIDRs("fe80::1%eth0"); err == nil {
		t.Fatalf("expected IPv6 zone identifier to be rejected")
	}
}

func TestTargetCIDRAllowlistEnforcedAndAudited(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "cidr.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	svc := pam.NewService(st, auditLog, false, []byte("test-ticket-secret-32-bytes-long"))
	admin := &auth.User{ID: "u-admin", Email: "carol@acme.demo", Role: auth.RoleAdmin}
	op := &auth.User{ID: "u-op", Email: "alice@acme.demo", Role: auth.RoleOperator}

	// Seed users to satisfy foreign keys on access_requests.
	_, _ = st.DB().ExecContext(ctx, `
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at)
		VALUES ('u-op', 'alice@acme.demo', 'Alice', 'operator', 'local', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`)

	tgt, err := svc.CreateTarget(ctx, admin, "10.10.0.1", pam.TargetInput{
		Name:         "syd-blaktail-only",
		Protocol:     pam.ProtocolSSH,
		Hostname:     "10.10.0.20",
		Port:         22,
		EAMTier:      1,
		AllowedCIDRs: "100.64.0.0/10, 10.10.0.0/16",
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	if tgt.AllowedCIDRs != "100.64.0.0/10, 10.10.0.0/16" {
		t.Fatalf("unexpected persisted allowed_cidrs: %q", tgt.AllowedCIDRs)
	}

	// 1. Request from outside permitted CIDR (e.g. offshore public IP) MUST fail with ErrSourceIPNotAllowed!
	_, err = svc.CreateRequest(ctx, op, "198.51.100.77", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Attempt from unapproved egress IP",
	})
	if !errors.Is(err, pam.ErrSourceIPNotAllowed) {
		t.Fatalf("expected ErrSourceIPNotAllowed, got %v", err)
	}

	// 2. Request from inside BlakTail CGNAT 100.64.12.5 succeeds!
	req, err := svc.CreateRequest(ctx, op, "100.64.12.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "BlakTail WireGuard verified session",
	})
	if err != nil || req.ID == "" {
		t.Fatalf("expected request from BlakTail CIDR to succeed, got err=%v", err)
	}

	// 3. Confirm high-severity access.ip_denied audit event recorded and chain intact.
	denied, err := auditLog.Query(ctx, audit.QueryFilter{Action: "access.ip_denied"}, true)
	if err != nil || len(denied) != 1 || denied[0].Severity != "high" {
		t.Fatalf("expected 1 high-severity access.ip_denied event, got err=%v events=%+v", err, denied)
	}
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid: %v %+v", err, ver)
	}
}
