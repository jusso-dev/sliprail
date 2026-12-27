package k8sproxy_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/k8sproxy"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const clusterToken = "cluster-admin-service-account-token"

// fakeCluster is a minimal Kubernetes API server that records what reaches it.
type fakeCluster struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
	body string
	gone chan struct{} // closed when a followed log stream is cut
}

func newFakeCluster(t *testing.T) *fakeCluster {
	c := &fakeCluster{gone: make(chan struct{})}
	reply := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "cluster=secret")
		_, _ = io.WriteString(w, body)
	}
	c.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.body = string(body)
		c.seen = append(c.seen, r.Clone(context.Background()))
		c.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+clusterToken {
			http.Error(w, "bad cluster token", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api":
			reply(w, `{"kind":"APIVersions","versions":["v1"]}`)
		case "/apis":
			reply(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[]}`)
		case "/api/v1":
			reply(w, `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","list","delete"],"shortNames":["po"]},{"name":"pods/log","namespaced":true,"kind":"Pod","verbs":["get"]},{"name":"pods/exec","namespaced":true,"kind":"PodExecOptions","verbs":["create"]}]}`)
		case "/api/v1/namespaces/web/pods":
			reply(w, `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[{"kind":"Pod","apiVersion":"v1","metadata":{"name":"api-0","namespace":"web"}}]}`)
		case "/api/v1/namespaces/web/pods/api-0":
			reply(w, `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"api-0","namespace":"web"},"spec":{"containers":[{"name":"api"}]},"status":{"phase":"Running"}}`)
		case "/api/v1/namespaces/web/pods/api-0/exec":
			if r.Header.Get("Upgrade") != "" {
				serveExec(w, r)
				return
			}
			reply(w, `{"kind":"Status","status":"Success"}`)
		case "/api/v1/namespaces/web/pods/api-0/log":
			_, _ = io.WriteString(w, "first line\n")
			w.(http.Flusher).Flush()
			if r.URL.Query().Get("follow") == "true" {
				<-r.Context().Done()
				close(c.gone)
			}
		default:
			reply(w, `{"kind":"Status","status":"Success"}`)
		}
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *fakeCluster) last(t *testing.T) *http.Request {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.seen) == 0 {
		t.Fatalf("nothing reached the cluster")
	}
	return c.seen[len(c.seen)-1]
}

func (c *fakeCluster) lastBody() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.body
}

func (c *fakeCluster) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

type env struct {
	*testing.T
	cfg     *config.Config
	st      *store.Store
	pam     *pam.Service
	audit   *audit.Logger
	cluster *fakeCluster
	server  *httptest.Server
	admin   *auth.User
	op      *auth.User
	opAuth  *http.Cookie
	grant   pam.AccessRequest
	target  pam.Target
	live    *sshproxy.SessionRegistry
}

func newEnv(t *testing.T, metadata map[string]string, mutate func(*config.Config, *pam.TargetInput)) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{T: t, cluster: newFakeCluster(t)}
	var err error
	if e.st, err = store.Open(filepath.Join(t.TempDir(), "k8s.db")); err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = e.st.Close() })
	key := bytes.Repeat([]byte{7}, 32)
	e.cfg = &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, VaultKey: key, SSHIdleTimeout: 15 * time.Minute, RecordingsDir: filepath.Join(t.TempDir(), "recordings")}
	e.audit = audit.NewLogger(e.st, nil)
	authSvc := auth.NewService(e.st, e.cfg, e.audit)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	br := broker.NewBroker(e.st, cipher, e.audit)
	e.pam = pam.NewService(e.st, e.audit, false, key)
	registry := sshproxy.NewSessionRegistry()
	e.pam.SetSessionTerminator(registry)
	e.live = registry

	signIn := func(email string, role auth.Role) (*auth.User, string) {
		t.Helper()
		// Federated sign-in avoids the deliberate cost of hashing passwords in every test.
		u, token, _, err := authSvc.UpsertOIDCUser(ctx, auth.OIDCIdentity{Subject: email, Email: email, DisplayName: email, Role: role}, "127.0.0.1", "test")
		if err != nil {
			t.Fatalf("sign in %s: %v", email, err)
		}
		return u, token
	}
	var token string
	e.admin, _ = signIn("admin@acme.au", auth.RoleAdmin)
	e.op, token = signIn("op@acme.au", auth.RoleOperator)
	e.opAuth = &http.Cookie{Name: auth.SessionCookieName, Value: token}

	cred, err := br.Create(ctx, broker.ActorContext{UserID: e.admin.ID, Email: e.admin.Email, Role: "admin"}, broker.CreateInput{
		Name: "cluster-token", Provider: broker.ProviderLocal, Kind: broker.KindKubeToken, Token: clusterToken,
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	u, _ := url.Parse(e.cluster.URL)
	port, _ := strconv.Atoi(u.Port())
	meta := map[string]string{
		"namespace": "web", "impersonate_group": "platform-operators",
		pam.MetadataCACertificate: base64.StdEncoding.EncodeToString(certPEM(e.cluster.Server)),
	}
	for k, v := range metadata {
		meta[k] = v
	}
	auto := false
	in := pam.TargetInput{Name: "syd-aks-01", Protocol: pam.ProtocolKubernetes, Hostname: u.Hostname(), Port: port,
		Environment: pam.EnvDevelopment, EAMTier: 2, CredentialID: cred.ID, RequireApproval: &auto, Metadata: meta}
	if mutate != nil {
		mutate(e.cfg, &in)
	}
	if e.target, err = e.pam.CreateTarget(ctx, e.admin, "127.0.0.1", in); err != nil {
		t.Fatalf("create target: %v", err)
	}
	requestIP := "127.0.0.1"
	if in.AllowedCIDRs != "" {
		requestIP = "10.9.0.5"
	}
	if e.grant, err = e.pam.CreateRequest(ctx, e.op, requestIP, pam.CreateRequestInput{TargetID: e.target.ID, DurationMinutes: 30, Reason: "Check the web rollout"}); err != nil {
		t.Fatalf("create request: %v", err)
	}

	proxy := k8sproxy.NewService(e.cfg, e.audit, br, e.pam, registry)
	e.server = httptest.NewTLSServer(api.NewServer(e.cfg, e.st, e.audit, authSvc, br, e.pam, proxy.RegisterRoutes))
	t.Cleanup(e.server.Close)
	e.cfg.BaseURL = e.server.URL
	return e
}

func certPEM(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func (e *env) kubeconfig() (status int, body string, out k8sproxy.KubeconfigResponse) {
	e.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.server.URL+"/api/v1/requests/"+e.grant.ID+"/kubeconfig", nil)
	req.AddCookie(e.opAuth)
	res, err := e.server.Client().Do(req)
	if err != nil {
		e.Fatalf("request kubeconfig: %v", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var wrapped struct {
		Kubeconfig k8sproxy.KubeconfigResponse `json:"kubeconfig"`
	}
	_ = json.Unmarshal(raw, &wrapped)
	return res.StatusCode, string(raw), wrapped.Kubeconfig
}

type kubeClient struct {
	*env
	server, token string
	config        k8sproxy.KubeconfigResponse
}

func (e *env) connect() *kubeClient {
	e.Helper()
	status, body, cfg := e.kubeconfig()
	if status != http.StatusOK {
		e.Fatalf("kubeconfig failed (%d): %s", status, body)
	}
	field := func(name string) string {
		m := regexp.MustCompile(name + `: "([^"]+)"`).FindStringSubmatch(cfg.Kubeconfig)
		if m == nil {
			e.Fatalf("kubeconfig has no %s:\n%s", name, cfg.Kubeconfig)
		}
		return m[1]
	}
	return &kubeClient{env: e, server: field("server"), token: field("token"), config: cfg}
}

func (c *kubeClient) do(method, path string, headers map[string]string) (int, string) {
	c.Helper()
	req, err := http.NewRequest(method, c.server+path, nil)
	if err != nil {
		c.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := c.env.server.Client().Do(req)
	if err != nil {
		c.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.Header.Get("Set-Cookie") != "" {
		c.Errorf("%s %s: a cookie set by the cluster reached the client", method, path)
	}
	return res.StatusCode, string(body)
}

func (c *kubeClient) commands() []pam.SessionCommand {
	c.Helper()
	cmds, err := c.pam.ListSessionCommands(context.Background(), c.config.SessionID)
	if err != nil {
		c.Fatalf("list commands: %v", err)
	}
	return cmds
}

func (e *env) events(action string) []audit.Event {
	e.Helper()
	events, err := e.audit.Query(context.Background(), audit.QueryFilter{Action: action, Limit: 50}, false)
	if err != nil {
		e.Fatalf("query %s: %v", action, err)
	}
	return events
}

func TestProxyImpersonatesTheOperatorAndHidesTheClusterToken(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	if strings.Contains(c.config.Kubeconfig, clusterToken) {
		t.Fatalf("the kubeconfig exposes the cluster token")
	}
	status, body := c.do("GET", "/api/v1/namespaces/web/pods", map[string]string{"X-Forwarded-For": "1.2.3.4", "Cookie": "sliprail_session=abc"})
	if status != http.StatusOK || !strings.Contains(body, "api-0") {
		t.Fatalf("list pods failed (%d): %s", status, body)
	}
	got := c.cluster.last(t)
	if got.Header.Get("Impersonate-User") != "op@acme.au" || got.Header.Get("Impersonate-Group") != "platform-operators" {
		t.Fatalf("cluster saw the wrong identity: %v", got.Header)
	}
	for _, h := range []string{"Cookie", "X-Forwarded-For"} {
		if got.Header.Get(h) != "" {
			t.Errorf("%s leaked to the cluster", h)
		}
	}
	if n := len(c.events("session.command")); n != 1 {
		t.Fatalf("the request must also be in the tamper-evident ledger, got %d events", n)
	}
	if cmds := c.commands(); len(cmds) != 1 || cmds[0].Command != "list pods -n web" || cmds[0].Flagged {
		t.Fatalf("expected one recorded request, got %+v", cmds)
	}

	var stored int
	if err := c.st.DB().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE details_json LIKE '%' || ? || '%'`, c.token).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("the session token was written to the ledger (%d rows, err=%v)", stored, err)
	}
}

// A proxy that honours "Connection: Impersonate-User" after adding that header would drop it, and
// the request would run with the service account's own, much wider, permissions.
func TestClientCannotStripOrChooseItsIdentity(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	status, body := c.do("GET", "/api/v1/namespaces/web/pods", map[string]string{"Connection": "Impersonate-User, Impersonate-Group, Authorization"})
	if status != http.StatusOK {
		t.Fatalf("request failed (%d): %s", status, body)
	}
	if got := c.cluster.last(t); got.Header.Get("Impersonate-User") != "op@acme.au" || got.Header.Get("Impersonate-Group") != "platform-operators" {
		t.Fatalf("the client removed Sliprail's impersonation headers: %v", got.Header)
	}

	before := c.cluster.count()
	for _, h := range []string{"Impersonate-User", "impersonate-group", "Impersonate-Uid", "Impersonate-Extra-Scopes"} {
		if status, body := c.do("GET", "/api/v1/namespaces/web/pods", map[string]string{h: "system:masters"}); status != http.StatusForbidden || !strings.Contains(body, "remove --as") {
			t.Errorf("%s was accepted (%d): %s", h, status, body)
		}
	}
	if c.cluster.count() != before {
		t.Fatalf("a refused request reached the cluster")
	}
	if n := len(c.events("session.k8s_request_refused")); n != 4 {
		t.Fatalf("expected 4 refusals in the ledger, got %d", n)
	}
}

func TestUnrecordableAndPersistentAccessIsBlocked(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	before := c.cluster.count()
	for _, path := range []string{
		"/api/v1/namespaces/web/pods/api-0/exec?command=id",
		"/api/v1/namespaces/web/pods/api-0/ex%65c?command=id",
		"/api/v1/namespaces/web/pods/api-0%2Fexec?command=id",
		"/api/v1/namespaces/web/pods/api-0/portforward",
		"/api/v1/nodes/n1/proxy/run/web/api-0/api",
		"/api/v1/namespaces/web/serviceaccounts/ci/token",
	} {
		if status, body := c.do("POST", path, nil); status != http.StatusForbidden || !strings.Contains(body, `"kind":"Status"`) {
			t.Errorf("%s was not blocked (%d): %s", path, status, body)
		}
	}
	if c.cluster.count() != before {
		t.Fatalf("a blocked request reached the cluster")
	}
}

func TestInteractiveExtensionsAreBlocked(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	before := c.cluster.count()
	status, body := c.do("GET", "/apis/subresources.kubevirt.io/v1/namespaces/web/virtualmachineinstances/vm1/console",
		map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	if status != http.StatusForbidden || c.cluster.count() != before {
		t.Fatalf("an unrecorded console was opened (%d): %s", status, body)
	}
}

func TestTokenSecretsCannotBeCreated(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	send := func(method, path, contentType, body string) int {
		t.Helper()
		req, _ := http.NewRequest(method, c.server+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Content-Type", contentType)
		res, err := c.env.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	const list, one = "/api/v1/namespaces/web/secrets", "/api/v1/namespaces/web/secrets/t?fieldManager=x"
	before := c.cluster.count()
	for name, status := range map[string]int{
		"JSON":              send("POST", list, "application/json", `{"kind":"Secret","type":"kubernetes.io/service-account-token"}`),
		"escaped JSON":      send("POST", list, "application/json", `{"kind":"Secret","type":"kubernetes.io\/service\u002daccount-token"}`),
		"server-side apply": send("PATCH", one, "application/apply-patch+yaml", "kind: Secret\ntype: kubernetes.io/service-account-token\n"),
	} {
		if status != http.StatusForbidden {
			t.Errorf("%s: a long-lived token could be created (%d)", name, status)
		}
	}
	if c.cluster.count() != before {
		t.Fatalf("a blocked secret reached the cluster")
	}

	const ordinary = `{"kind":"Secret","type":"Opaque","stringData":{"k":"v"}}`
	if status := send("POST", list, "application/json", ordinary); status != http.StatusOK {
		t.Fatalf("ordinary secrets must still work, got %d", status)
	}
	if got := c.cluster.lastBody(); got != ordinary {
		t.Fatalf("the cluster received a different body: %q", got)
	}
}

func TestDotSegmentsAreRefused(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	before := c.cluster.count()
	if status, _ := c.do("GET", "/api/v1/namespaces/web/pods/api-0/log/%2e%2e/exec", nil); status == http.StatusOK || c.cluster.count() != before {
		t.Fatalf("a path that a load balancer could rewrite was forwarded (%d)", status)
	}
}

func TestExecIsFlaggedWhenTheTargetAllowsIt(t *testing.T) {
	c := newEnv(t, map[string]string{"allow_exec": "true"}, nil).connect()
	if status, body := c.do("POST", "/api/v1/namespaces/web/pods/api-0/exec?command=cat&command=/etc/passwd", nil); status != http.StatusOK {
		t.Fatalf("exec should be forwarded (%d): %s", status, body)
	}
	cmds := c.commands()
	if len(cmds) != 1 || !cmds[0].Flagged || cmds[0].Command != "exec pods/api-0 -n web -- cat /etc/passwd" {
		t.Fatalf("exec must be recorded with its command and flagged, got %+v", cmds)
	}
	if len(c.events("session.command_flagged")) != 1 {
		t.Fatalf("expected an alert for exec")
	}
}

func TestRevokingTheGrantStopsAccessAndCutsStreams(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	req, _ := http.NewRequest("GET", c.server+"/api/v1/namespaces/web/pods/api-0/log?follow=true", nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.env.server.Client().Do(req)
	if err != nil {
		t.Fatalf("follow logs: %v", err)
	}
	defer res.Body.Close()
	stream := bufio.NewReader(res.Body)
	if line, err := stream.ReadString('\n'); err != nil || line != "first line\n" {
		t.Fatalf("logs must stream as they arrive, got %q (err=%v)", line, err)
	}

	if _, killed, err := c.pam.RevokeGrant(context.Background(), c.admin, "127.0.0.1", c.grant.ID, "Change cancelled"); err != nil || killed != 1 {
		t.Fatalf("revoke: killed=%d err=%v", killed, err)
	}
	select {
	case <-c.cluster.gone:
	case <-time.After(5 * time.Second):
		t.Fatalf("the open log stream survived revocation")
	}
	if status, _ := c.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusUnauthorized {
		t.Fatalf("the old kubeconfig still works after revocation (%d)", status)
	}
	ses, err := c.pam.GetSession(context.Background(), c.config.SessionID)
	if err != nil || ses.Status != pam.SessionKilled || ses.CommandCount != 1 {
		t.Fatalf("expected a killed session with 1 request, got %+v (err=%v)", ses, err)
	}
}

func TestKubeconfigTokensAreBoundToOneLiveSession(t *testing.T) {
	e := newEnv(t, nil, nil)
	first := e.connect()
	second := e.connect() // replaces the first
	if status, _ := first.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusUnauthorized {
		t.Errorf("a replaced kubeconfig still works (%d)", status)
	}
	if status, _ := second.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusOK {
		t.Errorf("the current kubeconfig must work (%d)", status)
	}
	forged := *second
	forged.token = "slk_" + strings.Repeat("A", 43)
	if status, _ := forged.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusUnauthorized {
		t.Errorf("a forged token was accepted (%d)", status)
	}
	cookieOnly := *second
	cookieOnly.token = ""
	if status, _ := cookieOnly.do("GET", "/api/v1/namespaces/web/pods", map[string]string{"Cookie": e.opAuth.String()}); status != http.StatusUnauthorized {
		t.Errorf("a console cookie must not reach the cluster (%d)", status)
	}
}

func TestIdleSessionEnds(t *testing.T) {
	c := newEnv(t, nil, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 300 * time.Millisecond }).connect()
	// An open log stream must not keep an otherwise idle session alive.
	req, _ := http.NewRequest("GET", c.server+"/api/v1/namespaces/web/pods/api-0/log?follow=true", nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.env.server.Client().Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("expected the session to work before it goes idle: %v", err)
	}
	defer res.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ses, err := c.pam.GetSession(context.Background(), c.config.SessionID)
		if err == nil && ses.Status == pam.SessionEnded && ses.TerminatedBy == "system:idle" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("idle session was not ended: %+v (err=%v)", ses, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, _ := c.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusUnauthorized {
		t.Fatalf("an idle kubeconfig still works (%d)", status)
	}
}

func TestClusterCertificateMustBeTrusted(t *testing.T) {
	c := newEnv(t, map[string]string{pam.MetadataCACertificate: ""}, nil).connect()
	status, body := c.do("GET", "/api/v1/namespaces/web/pods", nil)
	if status != http.StatusBadGateway || c.cluster.count() != 0 {
		t.Fatalf("an untrusted cluster received a request (%d): %s", status, body)
	}
}

func TestKubeconfigRefusals(t *testing.T) {
	e := newEnv(t, nil, nil)
	e.cfg.BaseURL = "http://pam.acme.au"
	if status, body, _ := e.kubeconfig(); status != http.StatusConflict || !strings.Contains(body, "HTTPS") {
		t.Errorf("expected a clear HTTPS message, got %d: %s", status, body)
	}
	e.cfg.BaseURL = e.server.URL

	noCred := newEnv(t, nil, func(_ *config.Config, in *pam.TargetInput) { in.CredentialID = "" })
	if status, body, _ := noCred.kubeconfig(); status != http.StatusConflict || !strings.Contains(body, "vault") {
		t.Errorf("expected a missing-credential message, got %d: %s", status, body)
	}

	limited := newEnv(t, nil, func(_ *config.Config, in *pam.TargetInput) { in.AllowedCIDRs = "10.9.0.0/16" })
	if status, _, _ := limited.kubeconfig(); status != http.StatusForbidden {
		t.Errorf("a source address outside the allowlist was accepted (%d)", status)
	}
}

func TestInvalidCACertificateIsRejectedOnTheTarget(t *testing.T) {
	e := newEnv(t, nil, nil)
	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("not a certificate"))} {
		if _, err := e.pam.CreateTarget(context.Background(), e.admin, "127.0.0.1", pam.TargetInput{
			Name: "bad-ca", Protocol: pam.ProtocolKubernetes, Hostname: "10.0.0.9", Port: 6443, Environment: pam.EnvDevelopment, EAMTier: 2,
			Metadata: map[string]string{pam.MetadataCACertificate: bad},
		}); err == nil {
			t.Errorf("CA certificate %q was accepted", bad)
		}
	}
}

// TestRealKubectl proves that the issued kubeconfig works with an unmodified kubectl.
func TestRealKubectl(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl is not installed")
	}
	c := newEnv(t, nil, nil).connect()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfgPath := write(c.config.Filename, []byte(c.config.Kubeconfig))
	caPath := write("sliprail-ca.pem", certPEM(c.env.server))
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, kubectl, append([]string{"--kubeconfig", cfgPath, "--certificate-authority", caPath, "--cache-dir", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := run("get", "pods", "-o", "name"); err != nil || strings.TrimSpace(out) != "pod/api-0" {
		t.Fatalf("kubectl get pods: %v\n%s", err, out)
	}
	if out, err := run("logs", "api-0"); err != nil || !strings.Contains(out, "first line") {
		t.Fatalf("kubectl logs: %v\n%s", err, out)
	}
	if out, err := run("exec", "api-0", "--", "id"); err != nil || strings.TrimSpace(out) != "ran: id" {
		t.Fatalf("kubectl exec: %v\n%s", err, out)
	}
	if rec := c.recordingOf(c.execSession(pam.SessionEnded)); !strings.Contains(rec, "ran: id") {
		t.Fatalf("kubectl exec was not recorded:\n%s", rec)
	}
	if out, err := run("get", "pods", "--as", "system:admin"); err == nil || !strings.Contains(out, "remove --as") {
		t.Fatalf("kubectl --as should fail with an explanation: %v\n%s", err, out)
	}

	var logged []string
	for _, cmd := range c.commands() {
		logged = append(logged, cmd.Command)
	}
	want := fmt.Sprint([]string{"list pods -n web", "get pods/api-0 -n web", "get pods/api-0 (log) -n web", "get pods/api-0 -n web",
		"exec pods/api-0 -n web -c api -- id"})
	if fmt.Sprint(logged) != want {
		t.Fatalf("recorded requests:\n got %v\nwant %v", logged, want)
	}
}
