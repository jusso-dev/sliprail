package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func TestVaultCredentialUsageVisibilityAndInUseDeleteGuard(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	adminCk := loginDemo(t, srv, "carol.admin@acme.demo")

	credRec := doJSON(t, srv, http.MethodPost, "/api/v1/credentials", adminCk, map[string]any{
		"name":     "prod-guard-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "vault-guard-secret",
	})
	if credRec.Code != http.StatusCreated {
		t.Fatalf("create credential status=%d body=%s", credRec.Code, credRec.Body.String())
	}
	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	_ = json.Unmarshal(credRec.Body.Bytes(), &credOut)

	tgtRec := doJSON(t, srv, http.MethodPost, "/api/v1/targets", adminCk, map[string]any{
		"name":          "syd-vault-guard-01",
		"protocol":      "ssh",
		"hostname":      "10.20.0.10",
		"port":          22,
		"environment":   "production",
		"eam_tier":      0,
		"credential_id": credOut.Credential.ID,
	})
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create target status=%d body=%s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtOut)

	// 1. Listing credentials reports bound target usage cleanly.
	listRec := doJSON(t, srv, http.MethodGet, "/api/v1/credentials", adminCk, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list credentials status=%d", listRec.Code)
	}
	var listOut struct {
		Credentials []broker.CredentialMetadata `json:"credentials"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listOut)
	var found *broker.CredentialMetadata
	for i := range listOut.Credentials {
		if listOut.Credentials[i].ID == credOut.Credential.ID {
			found = &listOut.Credentials[i]
		}
	}
	if found == nil || found.TargetsUsingCount != 1 || len(found.BoundTargets) != 1 || found.BoundTargets[0] != "syd-vault-guard-01" {
		t.Fatalf("expected bound target metadata on credential, got %+v", found)
	}

	// 2. Non-forced DELETE must fail closed with 409 Conflict while bound!
	delRec := doJSON(t, srv, http.MethodDelete, "/api/v1/credentials/"+credOut.Credential.ID, adminCk, nil)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when deleting bound credential, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// 3. Forced DELETE (?force=true) atomically unbinds the target and deletes the credential.
	forceRec := doJSON(t, srv, http.MethodDelete, "/api/v1/credentials/"+credOut.Credential.ID+"?force=true", adminCk, nil)
	if forceRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on forced delete, got %d: %s", forceRec.Code, forceRec.Body.String())
	}
	getTgtRec := doJSON(t, srv, http.MethodGet, "/api/v1/targets/"+tgtOut.Target.ID, adminCk, nil)
	var afterTgt struct {
		Target pam.Target `json:"target"`
	}
	_ = json.Unmarshal(getTgtRec.Body.Bytes(), &afterTgt)
	if afterTgt.Target.CredentialID != "" {
		t.Fatalf("expected target credential_id cleared after forced delete, got %q", afterTgt.Target.CredentialID)
	}
}
