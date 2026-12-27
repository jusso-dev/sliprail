package rdp_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// rdpRig is a server with one remote desktop target and one operator who may use it.
type rdpRig struct {
	pam    *pam.Service
	audit  *audit.Logger
	admin  *auth.User
	url    string
	header http.Header
}

func newRDPRig(t *testing.T, guacdAddr string) *rdpRig {
	t.Helper()
	ctx := context.Background()
	dir, key := t.TempDir(), make([]byte, 32)
	st, err := store.Open(filepath.Join(dir, "rdp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{BaseURL: "http://127.0.0.1", RecordingsDir: filepath.Join(dir, "recordings"), AuthMode: config.AuthModeLocal,
		SessionTTL: time.Hour, SSHIdleTimeout: 15 * time.Minute, GuacdAddr: guacdAddr, VaultKey: key}
	logger := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, logger)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	br, pamSvc, reg := broker.NewBroker(st, cipher, logger), pam.NewService(st, logger, false, key), sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(reg)
	srv := httptest.NewServer(api.NewServer(cfg, st, logger, authSvc, br, pamSvc, rdp.NewService(cfg, logger, br, pamSvc, reg, nil).RegisterRoutes))
	t.Cleanup(srv.Close)

	signIn := func(email string, role auth.Role) (*auth.User, string) {
		u, token, _, err := authSvc.UpsertOIDCUser(ctx, auth.OIDCIdentity{Subject: email, Email: email, DisplayName: email, Role: role}, "127.0.0.1", "test")
		if err != nil {
			t.Fatal(err)
		}
		return u, token
	}
	admin, _ := signIn("admin@acme.au", auth.RoleAdmin)
	op, token := signIn("op@acme.au", auth.RoleOperator)
	cred, err := br.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"},
		broker.CreateInput{Name: "rdp", Provider: broker.ProviderLocal, Kind: broker.KindRDPPassword, Username: "ops", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	approval := false
	target, err := pamSvc.CreateTarget(ctx, admin, "", pam.TargetInput{Name: "win-01", Protocol: pam.ProtocolRDP, Hostname: "10.0.0.5", Port: 3389,
		Environment: pam.EnvDevelopment, EAMTier: 2, CredentialID: cred.ID, RequireApproval: &approval})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := pamSvc.CreateRequest(ctx, op, "127.0.0.1", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 30, Reason: "Remote desktop test"})
	if err != nil {
		t.Fatal(err)
	}
	return &rdpRig{pam: pamSvc, audit: logger, admin: admin,
		url:    "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/rdp?grant_id=" + grant.ID,
		header: http.Header{"Cookie": []string{auth.SessionCookieName + "=" + token}}}
}

// guacdArgs are the settings that the stand-ins for guacd ask for.
var guacdArgs = []string{"VERSION_1_5_0", "hostname", "port", "username", "password", "recording-path", "recording-name"}

// startRecording creates the recording file, as guacd does before it connects to the desktop.
func startRecording(args, connect []string) {
	value := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(connect) {
			return connect[i+1]
		}
		return ""
	}
	_ = os.MkdirAll(value("recording-path"), 0o700)
	_ = os.WriteFile(filepath.Join(value("recording-path"), value("recording-name")), []byte("4.sync,1.0;"), 0o600)
}

// A browser can stop reading, by accident or on purpose. The remote desktop must still be cut off at once.
func TestKillingRemoteDesktopDoesNotWaitForTheBrowser(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var drawn atomic.Int64
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(r)
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, guacdArgs...)...))
		for {
			instr, err := rdp.ReadGuacInstruction(r)
			if err != nil {
				return
			}
			if instr[0] == "connect" {
				startRecording(guacdArgs, instr)
				break
			}
		}
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$busy"))
		screen := rdp.EncodeGuacInstruction("img", strings.Repeat("A", 4000))
		for {
			n, err := io.WriteString(conn, screen)
			drawn.Add(int64(n))
			if err != nil {
				close(closed)
				return
			}
		}
	}()

	rig := newRDPRig(t, ln.Addr().String())
	ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	var sessions []pam.PAMSession
	for deadline := time.Now().Add(15 * time.Second); len(sessions) == 0; time.Sleep(20 * time.Millisecond) {
		if sessions, err = rig.pam.ListSessions(ctx, nil, string(pam.SessionActive)); err != nil || time.Now().After(deadline) {
			t.Fatalf("the session did not start: %v", err)
		}
	}
	// Wait until the browser's unread data has filled every buffer on the way.
	for last, still := int64(-1), 0; still < 15; time.Sleep(20 * time.Millisecond) {
		if now := drawn.Load(); now != last {
			last, still = now, 0
		} else {
			still++
		}
	}
	go func() { _, _ = rig.pam.KillSession(ctx, rig.admin, "", sessions[0].ID, "Stop now") }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the remote desktop was still connected a second after the kill switch was used")
	}
}

// guacd writes the recording. If it does not share a folder with Sliprail, nobody would find out until they needed
// the recording, so the session must not start.
func TestRemoteDesktopDoesNotStartWithoutARecording(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = rdp.ReadGuacInstruction(r)
		_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction(append([]string{"args"}, guacdArgs...)...))
		for {
			instr, err := rdp.ReadGuacInstruction(r)
			if err != nil {
				return
			}
			if instr[0] == "connect" {
				_, _ = io.WriteString(conn, rdp.EncodeGuacInstruction("ready", "$unrecorded")+rdp.EncodeGuacInstruction("img", "secret screen"))
			}
		}
	}()

	rig := newRDPRig(t, ln.Addr().String())
	ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)
	var shown strings.Builder
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		shown.Write(data)
	}
	if !strings.Contains(shown.String(), "could not be recorded") || strings.Contains(shown.String(), "secret screen") {
		t.Fatalf("the operator should see the reason and nothing from the desktop, got %q", shown.String())
	}
	select {
	case <-gone:
	case <-ctx.Done():
		t.Fatal("the connection to guacd was left open")
	}
	if live, err := rig.pam.ListSessions(ctx, nil, string(pam.SessionActive)); err != nil || len(live) != 0 {
		t.Fatalf("expected no live session, got %d, %v", len(live), err)
	}
	failed, err := rig.audit.Query(ctx, audit.QueryFilter{Action: "session.failed", Limit: 5}, true)
	if err != nil || len(failed) != 1 || failed[0].Severity != "high" {
		t.Fatalf("expected one high severity failure in the audit log, got %+v, %v", failed, err)
	}
}

// A browser cannot see the status code of a refused WebSocket, so the reason must reach the operator another way.
func TestOperatorIsToldWhyTheDesktopDidNotOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nobodyListens := ln.Addr().String()
	_ = ln.Close()

	rig := newRDPRig(t, nobodyListens)
	ws, _, err := websocket.Dial(ctx, rig.url, &websocket.DialOptions{HTTPHeader: rig.header})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	_, data, err := ws.Read(ctx)
	if err != nil || !strings.Contains(string(data), "could not reach guacd") || strings.Contains(string(data), nobodyListens) {
		t.Fatalf("expected a plain reason without the server's internal address, got %q, %v", data, err)
	}
	failed, err := rig.audit.Query(ctx, audit.QueryFilter{Action: "session.failed", Limit: 5}, true)
	if err != nil || len(failed) != 1 || !strings.Contains(fmt.Sprint(failed[0].Details), nobodyListens) {
		t.Fatalf("expected the detail in the audit log, got %+v, %v", failed, err)
	}
}
