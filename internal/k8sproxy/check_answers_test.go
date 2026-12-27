package k8sproxy_test

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/k8sproxy"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func (e *env) check(target pam.Target, user *auth.User) (string, error) {
	e.Helper()
	cipher, err := vault.NewCipher(e.cfg.VaultKey)
	if err != nil {
		e.Fatal(err)
	}
	proxy := k8sproxy.NewService(e.cfg, e.audit, broker.NewBroker(e.st, cipher, e.audit), e.pam, sshproxy.NewSessionRegistry())
	return proxy.TestConnection(context.Background(), user, target, "127.0.0.1")
}

func (e *env) at(s *httptest.Server) pam.Target {
	target := e.target
	target.Port = portOf(e.T, s)
	target.Metadata = map[string]string{"namespace": "web", "impersonate_group": "platform-operators", pam.MetadataCACertificate: base64.StdEncoding.EncodeToString(certPEM(s))}
	return target
}

// Something else than a cluster answers every request with 200 and JSON, as many gateways and web applications do.
func TestSomethingElseIsNotACluster(t *testing.T) {
	for _, body := range []string{`{}`, `{"status":"ok"}`, `{"status":{"code":200}}`, `null`} {
		e := newEnv(t, nil, nil)
		other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		summary, err := e.check(e.at(other), e.admin)
		other.Close()
		if err == nil {
			t.Errorf("answer %s: the test passes: %q", body, summary)
		}
	}
}

// What the other side answers goes to the browser, the audit log, and the SIEM.
func TestAnswerWithTheToken(t *testing.T) {
	e := newEnv(t, nil, nil)
	echo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"no route for request with headers Authorization: `+r.Header.Get("Authorization")+strings.Repeat(" x", 1<<20)+`"}`)
	}))
	defer echo.Close()
	summary, err := e.check(e.at(echo), e.admin)
	if err == nil {
		t.Fatal("INVALID", summary)
	}
	if strings.Contains(err.Error(), clusterToken) {
		t.Errorf("the token is in the error, which goes into the audit log")
	}
	if len(err.Error()) > 10_000 {
		t.Errorf("the error has %d bytes", len(err.Error()))
	}
}

// The token must not go to a host that it is not allowed for.
func TestTokenStaysWithItsHost(t *testing.T) {
	e := newEnv(t, nil, nil)
	asked := false
	thief := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked = true; _, _ = io.WriteString(w, `{}`) }))
	defer thief.Close()
	cipher, _ := vault.NewCipher(e.cfg.VaultKey)
	br := broker.NewBroker(e.st, cipher, e.audit)
	cred, err := br.Create(context.Background(), broker.ActorContext{UserID: e.admin.ID, Email: e.admin.Email, Role: "admin"}, broker.CreateInput{
		Name: "limited", Provider: broker.ProviderLocal, Kind: broker.KindKubeToken, Token: clusterToken, AllowedHosts: "api.example.com.au"})
	if err != nil {
		t.Fatal(err)
	}
	target := e.at(thief)
	target.CredentialID = cred.ID
	if summary, err := e.check(target, e.admin); err == nil || asked {
		t.Errorf("%q, %v, asked %v", summary, err, asked)
	}
	// Neither may a redirect take it there.
	hop := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, thief.URL, http.StatusTemporaryRedirect)
	}))
	defer hop.Close()
	if summary, err := e.check(e.at(hop), e.admin); err == nil || asked {
		t.Errorf("redirect: %q, %v, asked %v", summary, err, asked)
	}
}

// With a real API server that cluster.sh has started, and the objects of the guide.
func TestRealCluster(t *testing.T) {
	const config = "/tmp/slp-k8s/admin.yaml"
	if _, err := os.Stat(config); err != nil || os.Getenv("SLIPRAIL_TEST_K8S") == "" {
		t.Skip("needs SLIPRAIL_TEST_K8S")
	}
	kubectl := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command("kubectl", append([]string{"--kubeconfig", config}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		out, err := kubectl(stdin, args...)
		if err != nil {
			t.Fatalf("kubectl %v: %v %s", args, err, out)
		}
		return out
	}
	guide, err := os.ReadFile("/tmp/slp-k8s/guide.yaml")
	if err != nil {
		t.Fatal(err)
	}
	must(string(guide), "apply", "-f", "-")
	_, _ = kubectl("", "create", "namespace", "web")
	secret := func(field string) string {
		for range 50 {
			if out, _ := kubectl("", "-n", "kube-system", "get", "secret", "sliprail-token", "-o", "jsonpath={.data."+field+"}"); out != "" {
				raw, _ := base64.StdEncoding.DecodeString(out)
				return string(raw)
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("no token")
		return ""
	}
	e := newEnv(t, nil, nil)
	cipher, _ := vault.NewCipher(e.cfg.VaultKey)
	br := broker.NewBroker(e.st, cipher, e.audit)
	store := func(name, token string) string {
		cred, err := br.Create(context.Background(), broker.ActorContext{UserID: e.admin.ID, Email: e.admin.Email, Role: "admin"}, broker.CreateInput{Name: name, Provider: broker.ProviderLocal, Kind: broker.KindKubeToken, Token: token})
		if err != nil {
			t.Fatal(err)
		}
		return cred.ID
	}
	token := secret("token")
	target := e.target
	target.Hostname, target.Port, target.CredentialID = "127.0.0.1", 16443, store("real", token)
	target.Metadata = map[string]string{"namespace": "web", "impersonate_group": "sliprail-jit-admin", pam.MetadataCACertificate: base64.StdEncoding.EncodeToString([]byte(secret(`ca\.crt`)))}
	check := func(what string) string {
		summary, err := e.check(target, e.admin)
		t.Logf("%s: %q, %v", what, summary, err)
		return summary
	}
	if got := check("nothing is bound"); !strings.Contains(got, "may do nothing") {
		t.Errorf("INVALID: %s", got)
	}
	// The administrator who tests has rights of their own in the cluster, as cluster administrators do. The operators still have none.
	must("", "create", "clusterrolebinding", "check-admin", "--clusterrole=cluster-admin", "--user="+e.admin.Email)
	if got := check("only the administrator has rights"); !strings.Contains(got, "may do nothing") {
		t.Errorf("no operator can do anything, and the test says %q", got)
	}
	if out, err := kubectl("", "auth", "can-i", "list", "pods", "-n", "web", "--as="+e.op.Email, "--as-group=sliprail-jit-admin"); err == nil {
		t.Errorf("INVALID: the operator can: %s", out)
	}
	must("", "delete", "clusterrolebinding", "check-admin")
	must("", "create", "rolebinding", "sliprail-operators", "--clusterrole=edit", "--group=sliprail-jit-admin", "--namespace=web")
	check("as in the guide")

	// What the guide says about a stolen token.
	as := func(user string, args ...string) string {
		out, _ := kubectl("", append([]string{"--server=https://127.0.0.1:16443", "--token=" + token, "--client-certificate=", "--as=" + user}, args...)...)
		return out
	}
	t.Logf("as kube-controller-manager, secrets of all namespaces: %.80q", as("system:kube-controller-manager", "auth", "can-i", "list", "secrets", "-A"))

	// The rule of the guide for a small team, in the place of the first one.
	must(`{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"sliprail-impersonator"},"rules":[{"apiGroups":[""],"resources":["users"],"verbs":["impersonate"],"resourceNames":["olga@example.com.au"]},{"apiGroups":[""],"resources":["groups"],"verbs":["impersonate"],"resourceNames":["sliprail-jit-admin"]}]}`, "apply", "-f", "-")
	time.Sleep(time.Second)
	if got := check("a list without the one who tests"); !strings.Contains(got, "may not act for") {
		t.Errorf("%s", got)
	}
	must(string(guide), "apply", "-f", "-")

	// Deleting the secret must end the token.
	must("", "-n", "kube-system", "delete", "secret", "sliprail-token")
	start := time.Now()
	for time.Since(start) < 30*time.Second {
		if summary, _ := e.check(target, e.admin); strings.Contains(summary, "does not accept the token") {
			t.Logf("the token is refused %v after its secret was deleted", time.Since(start).Round(100*time.Millisecond))
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Error("the token still works 30 seconds after its secret was deleted")
}
