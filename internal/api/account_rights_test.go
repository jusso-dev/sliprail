package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// The administrators' group is set to pam-admins. Groups that only happen to be called admin, approver, or auditor
// belong to something else.
func TestOnlyTheConfiguredGroupsGiveARole(t *testing.T) {
	idp := startMockOIDCProvider(t)
	defer idp.server.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "rights.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := make([]byte, 32)
	cfg := &config.Config{BaseURL: "http://localhost:8080", AuthMode: config.AuthModeOIDC, SessionTTL: time.Hour, VaultKey: key, OIDC: config.OIDCConfig{
		Issuer: idp.server.URL, ClientID: "sliprail-client-id", ClientSecret: "s", RedirectURL: "http://localhost:8080/api/v1/auth/oidc/callback",
		AdminGroup: "pam-admins", ApproverGroup: "pam-approvers", AuditorGroup: "pam-auditors", Scopes: []string{"openid"},
	}}
	log := audit.NewLogger(st, nil)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(cfg, st, log, auth.NewService(st, cfg, log), broker.NewBroker(st, cipher, log), pam.NewService(st, log, false, key))

	for _, group := range []string{"Admin", "sliprail.admin", "approver", "auditor"} {
		login := httptest.NewRecorder()
		srv.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
		state := idp.simulateAuthorize(login.Header().Get("Location"), "code-"+group, mockOIDCClaims{Subject: "sub-" + group, Email: group + "@acme.au", Groups: []string{"Staff", group}})
		callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=code-"+group+"&state="+state, nil)
		for _, c := range login.Result().Cookies() {
			callback.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, callback)
		var session *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				session = c
			}
		}
		if session == nil {
			t.Fatalf("no sign-in for %s: %d %s", group, rec.Code, rec.Body)
		}
		var me struct {
			User auth.User `json:"user"`
		}
		if err := json.Unmarshal(doJSON(t, srv, http.MethodGet, "/api/v1/auth/me", session, nil).Body.Bytes(), &me); err != nil {
			t.Fatal(err)
		}
		if me.User.Role != auth.RoleOperator {
			t.Errorf("a member of the unrelated group %q signed in as %s", group, me.User.Role)
		}
		if me.User.Role == auth.RoleAdmin {
			if rec := doJSON(t, srv, http.MethodGet, "/api/v1/users", session, nil); rec.Code == http.StatusOK {
				t.Errorf("and can use the administrator's pages")
			}
		}
	}
}

// Reads every GET address in the API reference as each kind of caller, and looks for what they should not see.
func TestWhatEachCallerCanRead(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	ctx := context.Background()
	admin, alice := loginDemo(t, srv, "carol.admin@acme.demo"), loginDemo(t, srv, "alice.operator@acme.demo")
	const password, reason, command = "Stored-Secret-Marker-1", "Reason-Marker-2", "echo Command-Marker-3"
	decode := func(rec *httptest.ResponseRecorder, key string) string {
		t.Helper()
		var out map[string]struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out[key].ID == "" {
			t.Fatalf("%s: %d %s", key, rec.Code, rec.Body)
		}
		return out[key].ID
	}
	cred := decode(doJSON(t, srv, http.MethodPost, "/api/v1/credentials", admin, map[string]any{"name": "c", "provider": "local", "kind": "ssh_password", "username": "u", "password": password}), "credential")
	target := decode(doJSON(t, srv, http.MethodPost, "/api/v1/targets", admin, map[string]any{"name": "syd-db-01", "protocol": "ssh", "hostname": "10.0.0.9", "eam_tier": 2, "credential_id": cred, "require_approval": false}), "target")
	request := decode(doJSON(t, srv, http.MethodPost, "/api/v1/requests", alice, map[string]any{"target_id": target, "duration_minutes": 15, "reason": reason}), "request")
	var aliceID string
	if err := st.DB().QueryRow(`SELECT id FROM users WHERE email = 'alice.operator@acme.demo'`).Scan(&aliceID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.PAM.CreateSession(ctx, pam.PAMSession{ID: "ses-alice", GrantID: request, TargetID: target, TargetName: "syd-db-01", Protocol: pam.ProtocolSSH,
		UserID: aliceID, UserEmail: "alice.operator@acme.demo", Status: pam.SessionEnded}); err != nil {
		t.Fatal(err)
	}
	if err := srv.PAM.RecordCommand(ctx, "ses-alice", 1, 1, command, false, true, "Flag-Marker-4"); err != nil {
		t.Fatal(err)
	}
	other, err := srv.Auth.CreateLocalUser(ctx, "olga@acme.au", "Olga", auth.RoleOperator, "Correct-Horse-7-Battery")
	if err != nil {
		t.Fatal(err)
	}
	_, olga, _, err := srv.Auth.AuthenticateLocal(ctx, other.Email, "Correct-Horse-7-Battery", "10.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}

	spec, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for method := range parseOpenAPIPathMethods(string(spec)) {
		path, ok := strings.CutSuffix(method, " get")
		if !ok || strings.Contains(path, "/connect/") || strings.HasSuffix(path, "/watch") || path == "/api/v1/auth/config" { // the last one lists the demo accounts
			continue
		}
		id := request
		if strings.Contains(path, "/sessions/") {
			id = "ses-alice"
		} else if strings.Contains(path, "/targets/") {
			id = target
		}
		paths = append(paths, strings.NewReplacer("{id}", id, "{session}", "x").Replace(path))
	}
	if len(paths) < 25 {
		t.Fatalf("only %d addresses found: %q", len(paths), paths)
	}
	read := func(bearer string, never ...string) (allowed int) {
		for _, path := range paths {
			for _, query := range []string{"", "?q=Marker&limit=1000", "?format=json&status="} {
				rec := doBearer(t, srv, http.MethodGet, path+query, bearer, nil)
				if rec.Code == http.StatusOK {
					allowed++
				}
				for _, secret := range never {
					if strings.Contains(rec.Body.String(), secret) {
						t.Errorf("GET %s%s shows %q", path, query, secret)
					}
				}
			}
		}
		return allowed
	}
	t.Logf("another operator could read %d of %d", read(olga, password, reason, command, "Flag-Marker-4", "alice.operator", "ses-alice", request), 3*len(paths))
	t.Logf("an administrator could read %d", read(admin.Value, password))
	auditor, err := srv.Auth.CreateLocalUser(ctx, "dora@acme.au", "Dora", auth.RoleAuditor, "Correct-Horse-7-Battery")
	if err != nil {
		t.Fatal(err)
	}
	for scope, never := range map[string][]string{
		auth.ScopeInventoryRead:  {password, reason, command, "ses-alice"},
		auth.ScopeComplianceRead: {password}, // the report has flagged commands in it, as evidence
		auth.ScopeSessionsRead:   {password, reason},
		auth.ScopeAuditRead:      {password, command},
	} {
		_, raw, err := srv.Auth.CreateAPIToken(ctx, auditor, "", scope+" token", []string{scope}, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s could read %d", scope, read(raw, never...))
	}
}
