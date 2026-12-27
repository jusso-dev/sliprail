package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
)

func TestCredentialVaultHealthProbeZeroExposureAndRBAC(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")
	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	opCk := loginDemo(t, srv, "alice.operator@acme.demo")

	// Create a local password credential and a generated Ed25519 SSH key credential.
	const secretPass = "UltraSecretAU!VaultPass999"
	pwRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials", adminCk, map[string]any{
		"name":     "probe-local-pass",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": secretPass,
	})
	if pwRec.Code != http.StatusCreated {
		t.Fatalf("create password cred failed: %d %s", pwRec.Code, pwRec.Body.String())
	}
	var pwOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	_ = json.Unmarshal(pwRec.Body.Bytes(), &pwOut)

	keyRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/generate-ssh-key", adminCk, map[string]any{
		"name":     "probe-ed25519-key",
		"username": "opsadmin",
	})
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("generate ssh key failed: %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &keyOut)

	// 1. Operator and auditor must be denied (403).
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/"+pwOut.Credential.ID+"/test", opCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator credential test, got %d", rec.Code)
	}
	if rec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/"+pwOut.Credential.ID+"/test", audCk, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor credential test, got %d", rec.Code)
	}

	// 2. Admin tests local password credential -> ok=true, NEVER leaks raw password!
	tRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/"+pwOut.Credential.ID+"/test", adminCk, nil)
	if tRec.Code != http.StatusOK {
		t.Fatalf("password probe status=%d: %s", tRec.Code, tRec.Body.String())
	}
	if strings.Contains(tRec.Body.String(), secretPass) {
		t.Fatalf("SECURITY FAILURE: raw secret leaked in credential test response")
	}
	var pwRes struct {
		Result broker.CredentialTestResult `json:"result"`
	}
	_ = json.Unmarshal(tRec.Body.Bytes(), &pwRes)
	if !pwRes.Result.OK || pwRes.Result.Provider != broker.ProviderLocal {
		t.Fatalf("expected OK local password probe, got %+v", pwRes.Result)
	}

	// 3. Admin tests generated Ed25519 key -> ok=true with verified SHA256 fingerprint and zero PEM leakage!
	kTestRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/"+keyOut.Credential.ID+"/test", adminCk, nil)
	if kTestRec.Code != http.StatusOK {
		t.Fatalf("key probe status=%d: %s", kTestRec.Code, kTestRec.Body.String())
	}
	if strings.Contains(kTestRec.Body.String(), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("SECURITY FAILURE: private key PEM leaked in credential test response")
	}
	var kRes struct {
		Result broker.CredentialTestResult `json:"result"`
	}
	_ = json.Unmarshal(kTestRec.Body.Bytes(), &kRes)
	if !kRes.Result.OK || !strings.HasPrefix(kRes.Result.Fingerprint, "SHA256:") {
		t.Fatalf("expected OK SSH key probe with SHA256 fingerprint, got %+v", kRes.Result)
	}

	// 4. Unconfigured external Azure Key Vault credential reports structured ok=false without crashing.
	akvRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials", adminCk, map[string]any{
		"name":         "probe-unconfigured-akv",
		"provider":     "azure_key_vault",
		"kind":         "ssh_private_key",
		"username":     "opsadmin",
		"external_ref": "https://au-syd-vault.vault.azure.net/secrets/prod-ssh",
	})
	var akvOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	_ = json.Unmarshal(akvRec.Body.Bytes(), &akvOut)
	akvTest := doJSON(t, srv, http.MethodPost, "/api/v1/credentials/"+akvOut.Credential.ID+"/test", adminCk, nil)
	if akvTest.Code != http.StatusOK {
		t.Fatalf("expected 200 diagnostic payload for unconfigured AKV probe, got %d: %s", akvTest.Code, akvTest.Body.String())
	}
	var akvRes struct {
		Result broker.CredentialTestResult `json:"result"`
	}
	_ = json.Unmarshal(akvTest.Body.Bytes(), &akvRes)
	if akvRes.Result.OK || akvRes.Result.Error == "" {
		t.Fatalf("expected ok=false diagnostic for unconfigured AKV credential, got %+v", akvRes.Result)
	}

	// 5. Verify credential.tested audit events were recorded and contain zero plaintext password.
	evts, err := srv.Audit.Query(ctx, audit.QueryFilter{Action: "credential.tested", Limit: 10}, false)
	if err != nil || len(evts) < 3 {
		t.Fatalf("expected >=3 credential.tested audit events, got %d (err=%v)", len(evts), err)
	}
	for _, ev := range evts {
		if strings.Contains(ev.DetailsJSON, secretPass) {
			t.Fatalf("SECURITY FAILURE: raw secret leaked into audit details")
		}
	}
}
