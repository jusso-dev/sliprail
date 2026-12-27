package sshproxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// Each test states what should happen, so a failure shows the fault.

type rightsGateway struct {
	*testing.T
	url   string
	pam   *pam.Service
	auth  *auth.Service
	audit *audit.Logger
	admin *auth.User
	cred  broker.CredentialMetadata
}

func newRightsGateway(t *testing.T) *rightsGateway {
	t.Helper()
	ctx, dir, key := context.Background(), t.TempDir(), make([]byte, 32)
	st, err := store.Open(filepath.Join(dir, "rights.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{BaseURL: "http://127.0.0.1", RecordingsDir: filepath.Join(dir, "recordings"), AuthMode: config.AuthModeLocal,
		SessionTTL: time.Hour, SSHIdleTimeout: 15 * time.Minute, MaxRecordingBytes: 8 << 20, VaultKey: key}
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g := &rightsGateway{T: t, audit: audit.NewLogger(st, nil)}
	g.auth = auth.NewService(st, cfg, g.audit)
	g.pam = pam.NewService(st, g.audit, false, key)
	br, registry := broker.NewBroker(st, cipher, g.audit), sshproxy.NewSessionRegistry()
	g.pam.SetSessionTerminator(registry)
	g.admin, _ = g.signIn("admin@acme.au", auth.RoleAdmin)
	if g.cred, err = br.Create(ctx, broker.ActorContext{Email: g.admin.Email}, broker.CreateInput{
		Name: "host-password", Provider: broker.ProviderLocal, Kind: broker.KindSSHPassword, Username: "opsadmin", Password: "the-real-password"}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.NewServer(cfg, st, g.audit, g.auth, br, g.pam, sshproxy.NewGateway(cfg, g.audit, br, g.pam, registry).RegisterRoutes))
	t.Cleanup(srv.Close)
	g.url = srv.URL
	return g
}

func (g *rightsGateway) signIn(email string, role auth.Role) (*auth.User, *http.Cookie) {
	g.Helper()
	u, token, _, err := g.auth.UpsertOIDCUser(context.Background(), auth.OIDCIdentity{Subject: email, Email: email, Role: role}, "10.0.0.9", "test")
	if err != nil {
		g.Fatal(err)
	}
	return u, &http.Cookie{Name: auth.SessionCookieName, Value: token}
}

func (g *rightsGateway) target(name, host string, port int) pam.TargetInput {
	off := false
	return pam.TargetInput{Name: name, Protocol: pam.ProtocolSSH, Hostname: host, Port: port, Environment: pam.EnvDevelopment, EAMTier: 2, CredentialID: g.cred.ID, RequireApproval: &off}
}

func (g *rightsGateway) dial(ctx context.Context, path string, cookie *http.Cookie) *websocket.Conn {
	g.Helper()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(g.url, "http")+path, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {cookie.String()}}})
	if err != nil {
		g.Fatal(err)
	}
	g.Cleanup(func() { _ = ws.CloseNow() })
	return ws
}

// follow collects what a terminal or an observer receives.
func follow(ctx context.Context, ws *websocket.Conn) (seen func(string) bool, closed *atomic.Bool) {
	var text atomic.Value
	text.Store("")
	closed = new(atomic.Bool)
	go func() {
		defer closed.Store(true)
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var f struct{ Data string }
			if json.Unmarshal(raw, &f) == nil {
				text.Store(text.Load().(string) + f.Data)
			}
		}
	}()
	return func(want string) bool {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !closed.Load(); time.Sleep(10 * time.Millisecond) {
			if strings.Contains(text.Load().(string), want) {
				return true
			}
		}
		return strings.Contains(text.Load().(string), want)
	}, closed
}

// openShell connects an operator to a real SSH server, and returns a function that types a command.
func (g *rightsGateway) openShell(ctx context.Context) (sessionID string, target pam.Target, op *auth.User, run func(string), seen func(string) bool) {
	g.Helper()
	host, err := demossh.Start(demossh.Config{ListenAddr: "127.0.0.1:0", Hostname: "syd-db-01", AllowedUser: "opsadmin", AllowedPassword: "the-real-password"})
	if err != nil {
		g.Fatal(err)
	}
	g.Cleanup(func() { _ = host.Close() })
	name, rawPort, _ := net.SplitHostPort(host.Addr())
	port, _ := strconv.Atoi(rawPort)
	if target, err = g.pam.CreateTarget(ctx, g.admin, "", g.target("syd-db-01", name, port)); err != nil {
		g.Fatal(err)
	}
	op, cookie := g.signIn("op@acme.au", auth.RoleOperator)
	grant, err := g.pam.CreateRequest(ctx, op, "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 30, Reason: "Planned work"})
	if err != nil {
		g.Fatal(err)
	}
	ws := g.dial(ctx, "/api/v1/sessions/connect/ssh?grant_id="+grant.ID, cookie)
	seen, _ = follow(ctx, ws)
	if !seen("opsadmin@syd-db-01") {
		g.Fatal("no prompt")
	}
	sessions, err := g.pam.ListSessions(ctx, nil, string(pam.SessionActive))
	if err != nil || len(sessions) != 1 {
		g.Fatalf("sessions: %+v, %v", sessions, err)
	}
	return sessions[0].ID, target, op, func(cmd string) {
		raw, _ := json.Marshal(map[string]string{"type": "input", "data": cmd + "\r"})
		if err := ws.Write(ctx, websocket.MessageText, raw); err != nil {
			g.Logf("typing: %v", err)
		}
	}, seen
}

func TestSuspendedAuditorStopsWatching(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	g := newRightsGateway(t)
	id, _, _, run, _ := g.openShell(ctx)
	eve, cookie := g.signIn("eve@acme.au", auth.RoleAuditor)
	seen, _ := follow(ctx, g.dial(ctx, "/api/v1/sessions/"+id+"/watch", cookie))
	run("echo before-suspension")
	if !seen("before-suspension") {
		t.Fatal("the auditor sees nothing")
	}
	off := false
	if _, err := g.auth.UpdateUser(ctx, g.admin, "", eve.ID, nil, &off); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	run("echo after-suspension")
	if seen("after-suspension") {
		t.Error("a suspended auditor still sees what the operator does")
	}
}

func TestTakingSomeoneOffTheListEndsTheirTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	g := newRightsGateway(t)
	_, target, _, run, seen := g.openShell(ctx)
	in := g.target(target.Name, target.Hostname, target.Port)
	in.AllowedPrincipals = "someone-else@acme.au"
	if _, err := g.pam.UpdateTarget(ctx, g.admin, "", target.ID, in); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.pam.ExpireStaleGrants(ctx); err != nil { // the server does this every few seconds
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	run("echo still-here")
	if seen("still-here\r\n") {
		t.Error("someone who may no longer use the target still has a working terminal on it")
	}
}

// An administrator points a target at a server of their own, tests it to capture the password, and puts it back.
func TestLogNamesTheHostThatGotAPassword(t *testing.T) {
	ctx := context.Background()
	g := newRightsGateway(t)
	signer, _, _, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var captured atomic.Value
	trap := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		captured.Store(string(pw))
		return nil, errors.New("no")
	}}
	trap.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _, _, _ = ssh.NewServerConn(c, trap)
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	target, err := g.pam.CreateTarget(ctx, g.admin, "", g.target("dc-01", "dc-01.acme.au", 22))
	if err != nil {
		t.Fatal(err)
	}
	mal, cookie := g.signIn("mal@acme.au", auth.RoleAdmin)
	if _, err := g.pam.UpdateTarget(ctx, mal, "", target.ID, g.target("dc-01", "localhost", port)); err != nil {
		t.Fatal(err)
	}
	httpJSON(t, http.MethodPost, g.url+"/api/v1/targets/"+target.ID+"/test-connection", cookie, nil, http.StatusOK, nil)
	if _, err := g.pam.UpdateTarget(ctx, mal, "", target.ID, g.target("dc-01", "dc-01.acme.au", 22)); err != nil {
		t.Fatal(err)
	}
	if captured.Load() != "the-real-password" {
		t.Fatalf("the trap got %v", captured.Load())
	}
	events, err := g.audit.Query(ctx, audit.QueryFilter{Actor: mal.Email, Limit: 50}, true)
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for _, e := range events {
		raw, _ := json.Marshal(e.Details)
		if strings.Contains(string(raw)+e.Reason, "localhost") || strings.Contains(string(raw)+e.Reason, strconv.Itoa(port)) {
			return // the host is there, as it should be
		}
		trail = append(trail, e.Action+" ["+e.Severity+"] "+string(raw))
	}
	t.Errorf("the stored password went to localhost:%d, and nothing in the log says so:\n%s", port, strings.Join(trail, "\n"))
}
