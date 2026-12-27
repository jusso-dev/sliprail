package k8sproxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// The bundles of a kubeconfig session and of kubectl exec are honest. SLIPRAIL_TEST_BINARY is the program that checks them.
func TestEvidenceOfKubernetes(t *testing.T) {
	program := os.Getenv("SLIPRAIL_TEST_BINARY")
	if program == "" {
		t.Skip("needs SLIPRAIL_TEST_BINARY, the path of the sliprail program")
	}
	ctx := context.Background()
	c := newEnv(t, nil, nil).connect()
	c.do("GET", "/api/v1/namespaces/web/pods", nil)
	c.do("GET", "/api/v1/namespaces/web/pods?labelSelector="+strings.Repeat("x", 6000), nil) // longer than the log shows
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.readUntil("$ ")
	shell.typeText("uptime\r")
	shell.readUntil("got uptime")
	shell.typeText("exit\r")
	shell.readUntil("")
	inner := c.execSession(pam.SessionEnded)
	if _, err := c.pam.KillSession(ctx, c.admin, "", c.config.SessionID, "Done"); err != nil {
		t.Fatal(err)
	}

	people := auth.NewService(c.st, c.cfg, c.audit)
	cipher, _ := vault.NewCipher(c.cfg.VaultKey)
	creds := broker.NewBroker(c.st, cipher, c.audit)
	gw := sshproxy.NewGateway(c.cfg, c.audit, creds, c.pam, c.live)
	srv := httptest.NewServer(api.NewServer(c.cfg, c.st, c.audit, people, creds, c.pam, gw.RegisterRoutes))
	defer srv.Close()
	_, token, _, err := people.UpsertOIDCUser(ctx, auth.OIDCIdentity{Subject: "aud", Email: "aud@acme.au", DisplayName: "aud", Role: auth.RoleAuditor}, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"kubeconfig": c.config.SessionID, "kubectl exec": inner.ID} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/"+id+"/evidence-bundle", nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", name, res.StatusCode, raw)
		}
		path := filepath.Join(t.TempDir(), "bundle.zip")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(program, "verify-bundle", "--file", path).CombinedOutput(); err != nil {
			t.Errorf("REFUSED: the honest bundle of %s: %s", name, out)
		} else {
			t.Logf("%s: %.120s", name, out)
		}
	}
}
