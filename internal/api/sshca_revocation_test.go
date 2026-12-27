package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestSSHCACertificateRevocationAndKRLSpecFeed(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	admCk := loginDemo(t, srv, "carol.admin@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// 1. Initialise SSH User CA and mint 2 ephemeral certificates.
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/ssh-ca/init", admCk, nil); rec.Code != http.StatusOK {
		t.Fatalf("init ssh ca failed: %d %s", rec.Code, rec.Body.String())
	}
	actor := broker.ActorContext{UserID: "u-op", Email: "alice.operator@acme.demo", Role: "operator", ClientIP: "10.0.0.5"}
	cert1, err := srv.Broker.IssueEphemeralUserCert(ctx, actor, "opsadmin", "t1", "syd-host-1", "s1", "g1", time.Now().UTC().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("issue cert 1: %v", err)
	}
	cert2, err := srv.Broker.IssueEphemeralUserCert(ctx, actor, "opsadmin", "t1", "syd-host-1", "s2", "g2", time.Now().UTC().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("issue cert 2: %v", err)
	}

	// 2. RBAC: operator and auditor cannot revoke serials (403); admin revokes cert1 serial.
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/ssh-ca/revocations", opCk, map[string]any{"serial": cert1.Serial}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator revoking cert serial, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/ssh-ca/revocations", audCk, map[string]any{"serial": cert1.Serial}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor revoking cert serial, got %d", rec.Code)
	}

	revRec := doJSON(t, srv, http.MethodPost, "/api/v1/ssh-ca/revocations", admCk, map[string]any{
		"serial": cert1.Serial,
		"key_id": cert1.KeyID,
		"reason": "Suspected workstation compromise",
	})
	if revRec.Code != http.StatusCreated {
		t.Fatalf("admin revoke cert serial failed: %d %s", revRec.Code, revRec.Body.String())
	}

	// 3. Issued certificate ledger now marks cert1 revoked=true active=false, while cert2 remains active=true.
	certsRec := doJSON(t, srv, http.MethodGet, "/api/v1/ssh-ca/certificates", audCk, nil)
	if certsRec.Code != http.StatusOK {
		t.Fatalf("list certs failed: %d", certsRec.Code)
	}
	var certsOut struct {
		Certificates []broker.IssuedSSHCertRecord `json:"certificates"`
	}
	_ = json.Unmarshal(certsRec.Body.Bytes(), &certsOut)
	var seen1, seen2 bool
	for _, c := range certsOut.Certificates {
		if c.Serial == int64(cert1.Serial) {
			seen1 = true
			if !c.Revoked || c.Active {
				t.Fatalf("expected revoked cert1 to have revoked=true active=false, got %+v", c)
			}
		}
		if c.Serial == int64(cert2.Serial) {
			seen2 = true
			if c.Revoked || !c.Active {
				t.Fatalf("expected unrevoked cert2 to have revoked=false active=true, got %+v", c)
			}
		}
	}
	if !seen1 || !seen2 {
		t.Fatalf("expected both cert1 and cert2 in issued ledger, got %+v", certsOut.Certificates)
	}

	// 4. Scoped inventory:read automation token can pull plain-text OpenSSH KRL spec for ssh-keygen -k!
	tokRec := doJSON(t, srv, http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Fleet SSH KRL Sync",
		"scopes":          []string{"inventory:read"},
		"expires_in_days": 30,
	})
	var tokOut struct {
		Plaintext string `json:"bearer_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)

	krlRec := doBearer(t, srv, http.MethodGet, "/api/v1/ssh-ca/revocations?format=krl-spec", tokOut.Plaintext, nil)
	if krlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 fetching KRL spec with inventory:read token, got %d: %s", krlRec.Code, krlRec.Body.String())
	}
	spec := krlRec.Body.String()
	if !strings.Contains(spec, "serial: 1\n") || strings.Contains(spec, "serial: 2\n") {
		t.Fatalf("unexpected OpenSSH KRL spec content:\n%s", spec)
	}
	if krlRec.Header().Get("X-Sliprail-Revoked-Count") != "1" {
		t.Fatalf("expected X-Sliprail-Revoked-Count=1, got %q", krlRec.Header().Get("X-Sliprail-Revoked-Count"))
	}

	// 5. Verify high-severity ssh_ca.cert_revoked audit event recorded.
	evs, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: "ssh_ca.cert_revoked", Severity: "high"}, false)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 high-severity ssh_ca.cert_revoked audit event, got len=%d err=%v", len(evs), err)
	}
}

func TestAutoKRLRevocationOnSessionKillAndGrantRevocation(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	admCk := loginDemo(t, srv, "carol.admin@acme.demo")
	appCk := loginDemo(t, srv, "bob.approver@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/ssh-ca/init", admCk, nil); rec.Code != http.StatusOK {
		t.Fatalf("init ssh ca failed: %d", rec.Code)
	}

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", admCk, map[string]any{
		"name":               "syd-ca-autokrl",
		"protocol":           "ssh",
		"hostname":           "10.0.5.5",
		"use_ssh_ca":         true,
		"ssh_cert_principal": "opsadmin",
	})
	_ = json.Unmarshal(tRec.Body.Bytes(), &tgtOut)

	createApprovedGrant := func(ticket string) pam.AccessRequest {
		rRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", opCk, map[string]any{
			"target_id":        tgtOut.Target.ID,
			"duration_minutes": 15,
			"reason":           "Auto-KRL revocation test",
			"ticket_ref":       ticket,
		})
		var rOut struct {
			Request pam.AccessRequest `json:"request"`
		}
		_ = json.Unmarshal(rRec.Body.Bytes(), &rOut)
		doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+rOut.Request.ID+"/approve", appCk, map[string]string{"note": "ok"})
		return rOut.Request
	}

	g1 := createApprovedGrant("CHG-2026-KRL1")
	g2 := createApprovedGrant("CHG-2026-KRL2")

	actor := broker.ActorContext{UserID: g1.RequesterID, Email: g1.RequesterEmail, Role: "operator", ClientIP: "10.0.0.1"}
	cert1, err := srv.Broker.IssueEphemeralUserCert(ctx, actor, "opsadmin", tgtOut.Target.ID, tgtOut.Target.Name, "ses-autokrl-1", g1.ID, time.Now().UTC().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("issue cert1: %v", err)
	}
	cert2, err := srv.Broker.IssueEphemeralUserCert(ctx, actor, "opsadmin", tgtOut.Target.ID, tgtOut.Target.Name, "ses-autokrl-2", g2.ID, time.Now().UTC().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("issue cert2: %v", err)
	}

	_, err = srv.PAM.CreateSession(ctx, pam.PAMSession{
		ID:         "ses-autokrl-1",
		GrantID:    g1.ID,
		TargetID:   tgtOut.Target.ID,
		TargetName: tgtOut.Target.Name,
		Protocol:   pam.ProtocolSSH,
		UserID:     g1.RequesterID,
		UserEmail:  g1.RequesterEmail,
		Status:     pam.SessionActive,
		ExpiresAt:  store.FormatTime(time.Now().UTC().Add(15 * time.Minute)),
	})
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}

	// 1. Killing session 1 automatically adds cert1's serial to the OpenSSH KRL!
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/sessions/ses-autokrl-1/kill", appCk, map[string]string{"reason": "Suspicious activity"}); rec.Code != http.StatusOK {
		t.Fatalf("kill session failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Revoking grant 2 automatically adds cert2's serial to the OpenSSH KRL!
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+g2.ID+"/revoke", appCk, map[string]string{"reason": "Change cancelled"}); rec.Code != http.StatusOK {
		t.Fatalf("revoke grant failed: %d %s", rec.Code, rec.Body.String())
	}

	krlRec := doJSON(t, srv, http.MethodGet, "/api/v1/ssh-ca/revocations?format=krl-spec", admCk, nil)
	if krlRec.Code != http.StatusOK {
		t.Fatalf("get krl-spec failed: %d", krlRec.Code)
	}
	spec := krlRec.Body.String()
	want1 := "serial: " + string(rune('0'+cert1.Serial)) + "\n"
	want2 := "serial: " + string(rune('0'+cert2.Serial)) + "\n"
	if !strings.Contains(spec, want1) || !strings.Contains(spec, want2) {
		t.Fatalf("expected both auto-revoked serials (%q and %q) in KRL spec, got:\n%s", want1, want2, spec)
	}
}
