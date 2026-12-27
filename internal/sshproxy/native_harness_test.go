package sshproxy_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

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

// startHost runs an SSH server whose session channels are handled by the test.
func startHost(t *testing.T, handle func(ch ssh.Channel, req *ssh.Request)) (host string, port int) {
	t.Helper()
	signer, _, _, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range chReqs {
							if req.Type == "shell" || req.Type == "subsystem" {
								go handle(ch, req)
								continue
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// nativeSSH is Sliprail's native SSH listener in front of one target, with an approved grant.
type nativeSSH struct {
	*testing.T
	cfg    *config.Config
	pam    *pam.Service
	audit  *audit.Logger
	broker *broker.Broker
	admin  *auth.User
	target pam.Target
	grant  pam.AccessRequest
	addr   *net.TCPAddr
	api    string
	cookie *http.Cookie
}

func newNativeSSH(t *testing.T, host string, port int, mutate func(*config.Config, *pam.TargetInput)) *nativeSSH {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "native.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	n := &nativeSSH{T: t, audit: audit.NewLogger(st, nil), cfg: &config.Config{
		BaseURL: "http://127.0.0.1", DBPath: filepath.Join(dir, "native.db"), RecordingsDir: filepath.Join(dir, "recordings"),
		AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, SSHIdleTimeout: 15 * time.Minute, MaxRecordingBytes: 8 << 20, VaultKey: key,
	}}
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(st, n.cfg, n.audit)
	br := broker.NewBroker(st, cipher, n.audit)
	n.broker = br
	n.pam = pam.NewService(st, n.audit, false, key)
	registry := sshproxy.NewSessionRegistry()
	n.pam.SetSessionTerminator(registry)

	signIn := func(email string, role auth.Role) (*auth.User, string) {
		t.Helper()
		u, token, _, err := authSvc.UpsertOIDCUser(ctx, auth.OIDCIdentity{Subject: email, Email: email, DisplayName: email, Role: role}, "127.0.0.1", "test")
		if err != nil {
			t.Fatalf("sign in %s: %v", email, err)
		}
		return u, token
	}
	n.admin, _ = signIn("admin@acme.au", auth.RoleAdmin)
	op, token := signIn("op@acme.au", auth.RoleOperator)
	n.cookie = &http.Cookie{Name: auth.SessionCookieName, Value: token}
	cred, err := br.Create(ctx, broker.ActorContext{UserID: n.admin.ID, Email: n.admin.Email, Role: "admin"}, broker.CreateInput{
		Name: "host-password", Provider: broker.ProviderLocal, Kind: broker.KindSSHPassword, Username: "opsadmin", Password: "secret",
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}
	auto := false
	in := pam.TargetInput{Name: "syd-files-01", Protocol: pam.ProtocolSSH, Hostname: host, Port: port, Environment: pam.EnvDevelopment, EAMTier: 2,
		CredentialID: cred.ID, RequireApproval: &auto}
	if mutate != nil {
		mutate(n.cfg, &in)
	}
	if n.target, err = n.pam.CreateTarget(ctx, n.admin, "", in); err != nil {
		t.Fatalf("create target: %v", err)
	}
	if n.grant, err = n.pam.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{TargetID: n.target.ID, DurationMinutes: 30, Reason: "Native SSH test"}); err != nil {
		t.Fatalf("create request: %v", err)
	}

	gw := sshproxy.NewGateway(n.cfg, n.audit, br, n.pam, registry)
	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	ln, _, err := gw.StartBastionServer(runCtx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start native SSH: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n.addr = ln.Addr().(*net.TCPAddr)
	srv := httptest.NewServer(api.NewServer(n.cfg, st, n.audit, authSvc, br, n.pam, gw.RegisterRoutes))
	t.Cleanup(srv.Close)
	n.api = srv.URL
	return n
}

// limitCredential stores the target's password again, for use on some hosts only.
func (n *nativeSSH) limitCredential(hosts string) {
	n.Helper()
	if _, err := n.broker.Rotate(context.Background(), broker.ActorContext{UserID: n.admin.ID, Email: n.admin.Email, Role: "admin"},
		n.target.CredentialID, broker.RotateInput{Password: "secret", AllowedHosts: &hosts}); err != nil {
		n.Fatal(err)
	}
}

func (n *nativeSSH) ticket() sshproxy.BastionTicket {
	n.Helper()
	var out struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(n.T, http.MethodPost, n.api+"/api/v1/requests/"+n.grant.ID+"/ssh-bastion-ticket", n.cookie, nil, http.StatusCreated, &out)
	return out.Ticket
}

func (n *nativeSSH) dial() *ssh.Client {
	n.Helper()
	client, err := ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.addr.Port)), &ssh.ClientConfig{
		User: n.ticket().Token, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		n.Fatalf("connect: %v", err)
	}
	n.Cleanup(func() { _ = client.Close() })
	return client
}

// liveSession waits for the first session to start.
func (n *nativeSSH) liveSession() pam.PAMSession {
	n.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		sessions, err := n.pam.ListSessions(context.Background(), nil, string(pam.SessionActive))
		if err != nil {
			n.Fatalf("list sessions: %v", err)
		}
		if len(sessions) == 1 {
			return sessions[0]
		}
		if time.Now().After(deadline) {
			n.Fatalf("expected one live session, got %d", len(sessions))
		}
	}
}

// sealedSession waits for the first finished session.
func (n *nativeSSH) sealedSession() pam.PAMSession {
	n.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		sessions, err := n.pam.ListSessions(context.Background(), nil, "")
		if err != nil {
			n.Fatalf("list sessions: %v", err)
		}
		if len(sessions) > 0 && sessions[0].Status != pam.SessionActive && sessions[0].RecordingSHA256 != "" {
			return sessions[0]
		}
		if time.Now().After(deadline) {
			n.Fatalf("no finished session, got %+v", sessions)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
