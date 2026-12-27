package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestSignedCLITicketVerificationRevocationAndFreeze(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	srv.Cfg.RDPGatewaySecret = "k8s-broker-shared-secret-2026"

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	aliceCk := loginDemo(t, srv, "alice.operator@acme.demo")
	bobCk := loginDemo(t, srv, "bob.approver@acme.demo")

	// 1. Register a Tier 0 Kubernetes cluster target and approve a JIT grant for Alice.
	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-eks-prod-01",
		"protocol":             "kubernetes",
		"hostname":             "k8s.syd.internal",
		"port":                 6443,
		"environment":          "production",
		"eam_tier":             0,
		"max_duration_minutes": 30,
		"metadata": map[string]string{
			"namespace":         "payments",
			"impersonate_group": "sliprail-k8s-tier0",
		},
	})
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create k8s target status=%d body=%s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	reqRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests", aliceCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Inspect production payments pod restarts",
		"ticket_ref":       "CHG-2026-K8S1",
	})
	if reqRec.Code != http.StatusCreated {
		t.Fatalf("create k8s request status=%d body=%s", reqRec.Code, reqRec.Body.String())
	}
	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_ = json.Unmarshal(reqRec.Body.Bytes(), &reqOut)

	if appRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/approve", bobCk, map[string]string{"note": "Approved"}); appRec.Code != http.StatusOK {
		t.Fatalf("approve k8s request status=%d", appRec.Code)
	}

	tickRec := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/cli-ticket", aliceCk, nil)
	if tickRec.Code != http.StatusOK {
		t.Fatalf("issue cli ticket status=%d body=%s", tickRec.Code, tickRec.Body.String())
	}
	var tickOut struct {
		Ticket pam.CLITicket `json:"ticket"`
	}
	_ = json.Unmarshal(tickRec.Body.Bytes(), &tickOut)
	if tickOut.Ticket.TargetID != tgtOut.Target.ID || tickOut.Ticket.Signature == "" {
		t.Fatalf("expected signed CLI ticket with target_id, got %+v", tickOut.Ticket)
	}

	verifyPayload := pam.CLITicketVerifyInput{
		TicketID:  tickOut.Ticket.TicketID,
		GrantID:   tickOut.Ticket.GrantID,
		TargetID:  tickOut.Ticket.TargetID,
		Principal: tickOut.Ticket.Principal,
		ExpiresAt: tickOut.Ticket.ExpiresAt,
		Signature: tickOut.Ticket.Signature,
	}
	postVerify := func(secret string, ck *http.Cookie, payload pam.CLITicketVerifyInput) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/cli-tickets/verify", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set("X-Sliprail-Gateway-Secret", secret)
		}
		if ck != nil {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 2. Unauthenticated or operator-authenticated verify requests must fail closed.
	if rec := postVerify("", nil, verifyPayload); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated verify, got %d", rec.Code)
	}
	if rec := postVerify("wrong-secret", nil, verifyPayload); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong gateway secret, got %d", rec.Code)
	}
	if deniedEvs, _ := srv.Audit.Query(context.Background(), audit.QueryFilter{Action: "cli.ticket_verify_denied", Severity: "high"}, false); len(deniedEvs) != 1 {
		t.Fatalf("expected 1 high-severity cli.ticket_verify_denied audit event, got %d", len(deniedEvs))
	}
	if rec := postVerify("", aliceCk, verifyPayload); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator role verify, got %d", rec.Code)
	}

	// 3. Valid ticket verified via external kube-apiserver gateway secret -> 200 OK with K8s claims!
	okRec := postVerify(srv.Cfg.RDPGatewaySecret, nil, verifyPayload)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 valid ticket verify, got %d: %s", okRec.Code, okRec.Body.String())
	}
	var verOut struct {
		Verification pam.CLITicketVerification `json:"verification"`
	}
	_ = json.Unmarshal(okRec.Body.Bytes(), &verOut)
	if !verOut.Verification.Valid || verOut.Verification.Namespace != "payments" || verOut.Verification.ImpersonateGroup != "sliprail-k8s-tier0" {
		t.Fatalf("unexpected CLI ticket verification output: %+v", verOut.Verification)
	}

	// 4. Tampered signature or principal is rejected immediately with 403.
	tampered := verifyPayload
	tampered.Principal = "eve@evil.example"
	if rec := postVerify(srv.Cfg.RDPGatewaySecret, nil, tampered); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tampered principal, got %d", rec.Code)
	}

	// 5. Activating Global Emergency Freeze invalidates the live CLI ticket immediately!
	if frz := doJSON(t, srv, http.MethodPost, "/api/v1/system/freeze", adminCk, map[string]any{
		"reason": "K8s incident containment",
	}); frz.Code != http.StatusOK {
		t.Fatalf("enable freeze status=%d", frz.Code)
	}
	if rec := postVerify(srv.Cfg.RDPGatewaySecret, nil, verifyPayload); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 while emergency freeze active, got %d", rec.Code)
	}
	_ = doJSON(t, srv, http.MethodPost, "/api/v1/system/unfreeze", adminCk, map[string]string{"reason": "Cleared"})

	// 6. Malformed JSON on optional-body endpoints must return 400 (not silently succeed);
	//    then revoking parent JIT grant permanently invalidates the signed CLI ticket!
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/revoke", strings.NewReader(`{"reason":`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.AddCookie(bobCk)
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON on optional-body revoke endpoint, got %d", badRec.Code)
	}
	if rev := doJSON(t, srv, http.MethodPost, "/api/v1/requests/"+reqOut.Request.ID+"/revoke", bobCk, map[string]string{"reason": "Work finished"}); rev.Code != http.StatusOK {
		t.Fatalf("revoke grant status=%d", rev.Code)
	}
	if rec := postVerify(srv.Cfg.RDPGatewaySecret, nil, verifyPayload); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after parent grant revoked, got %d", rec.Code)
	}
}
