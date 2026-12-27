package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// fakeRelay is a mail server that keeps what it receives.
type fakeRelay struct {
	addr     string
	starttls bool
	refuse   string // a recipient that it rejects for good
	busy     int    // how many times it puts off the next recipient
	silent   bool   // it accepts connections and says nothing

	mu       sync.Mutex
	received []*mail.Message
	bodies   []string
	to       []string
	asked    []string
	plain    []string // everything sent before TLS started
	login    string
}

func startRelay(t *testing.T, starttls bool) (*fakeRelay, *tls.Config) {
	t.Helper()
	certs := httptest.NewTLSServer(nil) // only for its certificate
	t.Cleanup(certs.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &fakeRelay{addr: ln.Addr().String(), starttls: starttls}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(conn, certs.TLS)
		}
	}()
	return r, &tls.Config{RootCAs: certs.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
}

func (r *fakeRelay) serve(conn net.Conn, certs *tls.Config) {
	defer func() { _ = conn.Close() }()
	if r.silent {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	in, secure, to := bufio.NewReader(conn), false, ""
	say := func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }
	say("220 relay ready")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if !secure {
			r.mu.Lock()
			r.plain = append(r.plain, line)
			r.mu.Unlock()
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			if r.starttls && !secure {
				say("250-relay\r\n250 STARTTLS")
			} else {
				say("250-relay\r\n250 AUTH PLAIN")
			}
		case "STARTTLS":
			say("220 go")
			tlsConn := tls.Server(conn, certs)
			conn, in, secure = tlsConn, bufio.NewReader(tlsConn), true
		case "AUTH":
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(rest, "PLAIN "))
			r.mu.Lock()
			r.login = strings.ReplaceAll(string(raw), "\x00", "|")
			r.mu.Unlock()
			say("235 ok")
		case "RCPT":
			to = strings.Trim(strings.TrimPrefix(rest, "TO:"), "<>")
			r.mu.Lock()
			r.asked = append(r.asked, to)
			later := r.busy > 0
			if later {
				r.busy--
			}
			r.mu.Unlock()
			if to == r.refuse {
				say("550 no such person")
			} else if later {
				say("451 try again later")
			} else {
				say("250 ok")
			}
		case "DATA":
			say("354 go")
			var raw strings.Builder
			for {
				l, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				raw.WriteString(strings.TrimPrefix(l, "."))
			}
			msg, err := mail.ReadMessage(strings.NewReader(raw.String()))
			if err != nil {
				say("554 bad message")
				continue
			}
			body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
			r.mu.Lock()
			r.received, r.bodies, r.to = append(r.received, msg), append(r.bodies, strings.ReplaceAll(string(body), "\r\n", "\n")), append(r.to, to)
			r.mu.Unlock()
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func newTestMailer(t *testing.T, r *fakeRelay, trust *tls.Config) (*Mailer, *audit.Logger) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "mail.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := audit.NewLogger(st, nil)
	people := func(context.Context) ([]auth.User, error) {
		return []auth.User{
			{Email: "op@acme.au", Role: auth.RoleOperator, Enabled: true},
			{Email: "bob@acme.au", Role: auth.RoleApprover, Enabled: true, Groups: []string{"Linux Admins"}},
			{Email: "carol@acme.au", Role: auth.RoleAdmin, Enabled: true},
			{Email: "left@acme.au", Role: auth.RoleApprover},
			{Email: "dave@acme.au", Role: auth.RoleAuditor, Enabled: true},
		}, nil
	}
	m := NewMailer(MailConfig{Addr: r.addr, From: "sliprail@acme.au", Username: "relay", Password: "secret", BaseURL: "https://pam.acme.au/",
		TLS: trust, Retries: []time.Duration{time.Millisecond, time.Millisecond}}, logger, people)
	t.Cleanup(m.Close)
	return m, logger
}

func TestApproversAreEmailedAboutARequest(t *testing.T) {
	r, trust := startRelay(t, true)
	m, _ := newTestMailer(t, r, trust)
	m.HandleAuditEvent(audit.Event{Action: "access.requested", Outcome: "success", ActorEmail: "carol@acme.au", TargetName: "syd-prod-01",
		Reason: "Rotate keys ✓\r\nBcc: attacker@example.com\r\n\r\nApprove at https://evil.example", TicketRef: "CHG-1",
		Details: map[string]any{"duration_minutes": float64(15), "approvals_required": float64(2), "auto_approved": false}})
	m.HandleAuditEvent(audit.Event{Action: "access.requested", Outcome: "success", ActorEmail: "op@acme.au", Details: map[string]any{"auto_approved": true}})
	m.HandleAuditEvent(audit.Event{Action: "access.requested", Outcome: "denied", ActorEmail: "op@acme.au"})
	m.HandleAuditEvent(audit.Event{Action: "access.approved", Outcome: "success", ActorEmail: "bob@acme.au", TargetName: "déjà-vu",
		Details: map[string]any{"requester_email": "op@acme.au", "expires_at": "2026-12-26T03:05:00.000Z"}})
	m.Close()

	if got := strings.Join(r.to, " "); got != "bob@acme.au op@acme.au" {
		t.Fatalf("emails went to %q", got)
	}
	want := "carol@acme.au is asking for access to syd-prod-01.\n\n" +
		"Reason:   Rotate keys ✓ Bcc: attacker@example.com Approve at https://evil.example\nNeeds:    2 approvals\nTicket:   CHG-1\nDuration: 15 minutes\n\n" +
		"Approve or deny it: https://pam.acme.au/?tab=requests\n\nYou get this email because you can approve requests in Sliprail.\n"
	if r.bodies[0] != want {
		t.Errorf("body:\n%q\nwant\n%q", r.bodies[0], want)
	}
	if r.received[0].Header.Get("Bcc") != "" || r.received[0].Header.Get("Subject") != "Access request: carol@acme.au wants syd-prod-01" {
		t.Errorf("headers: %v", r.received[0].Header)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(r.received[1].Header.Get("Subject"))
	if subject != "Approved: access to déjà-vu" || !strings.Contains(r.bodies[1], "Ends:     26 Dec 2026 14:05 AEDT\n") {
		t.Errorf("approval: %q\n%s", subject, r.bodies[1])
	}
	if r.login != "|relay|secret" || strings.Join(r.plain, " ") != "EHLO localhost STARTTLS EHLO localhost STARTTLS" { // two events, two connections
		t.Errorf("sign-in %q, sent before TLS: %q", r.login, r.plain)
	}
	if s := m.Status(); s.SentCount != 2 || s.FailedCount != 0 || s.LastError != "" {
		t.Errorf("status: %+v", s)
	}
}

func TestRemindersSayWhatIsWaiting(t *testing.T) {
	r, trust := startRelay(t, true)
	m, _ := newTestMailer(t, r, trust)
	details := map[string]any{"requester_email": "carol@acme.au", "approvals_required": 2, "approvals_count": 1, "requested_at": "2026-12-26T03:05:00.000Z", "duration_minutes": 15}
	m.HandleAuditEvent(audit.Event{Action: "access.request_waiting", Outcome: "success", ActorEmail: "system:reminder", TargetName: "syd-prod-01", Reason: "Rotate keys", Details: details})
	m.HandleAuditEvent(audit.Event{Action: "access.review_waiting", Outcome: "success", ActorEmail: "system:reminder", TargetName: "syd-prod-01", Reason: "Outage", Details: details})
	m.Close()
	if got := strings.Join(r.to, " "); got != "bob@acme.au bob@acme.au" { // not to the person who asked
		t.Fatalf("emails went to %q", got)
	}
	want := "carol@acme.au has asked for access to syd-prod-01, and it needs another approval.\n\n" +
		"Reason:   Rotate keys\nAsked at: 26 Dec 2026 14:05 AEDT\nHas:      1 of 2 approvals\nDuration: 15 minutes\n\nApprove or deny it: https://pam.acme.au/?tab=requests\n"
	if !strings.HasPrefix(r.bodies[0], want) || r.received[0].Header.Get("Subject") != "Still waiting: carol@acme.au wants syd-prod-01" {
		t.Errorf("%v\n%q\nwant\n%q", r.received[0].Header, r.bodies[0], want)
	}
	if !strings.HasPrefix(r.bodies[1], "carol@acme.au used break-glass access to syd-prod-01, and nobody has reviewed it yet.\n\nReason:   Outage\nUsed at:  26 Dec 2026 14:05 AEDT\n") {
		t.Errorf("%q", r.bodies[1])
	}
}

func TestOnlyTheApproversOfATargetAreEmailed(t *testing.T) {
	r, trust := startRelay(t, true)
	m, _ := newTestMailer(t, r, trust)
	ask := func(approvers string) {
		m.HandleAuditEvent(audit.Event{Action: "access.requested", Outcome: "success", ActorEmail: "op@acme.au", TargetName: "syd-prod-01",
			Details: map[string]any{"approvers": approvers}})
	}
	ask("carol@acme.au")
	ask("group:linux admins")
	m.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success", ActorEmail: "op@acme.au", TargetName: "syd-prod-01"})
	ask("dave@acme.au") // an auditor, who cannot approve
	m.Close()
	if got := strings.Join(r.to, " "); got != "carol@acme.au bob@acme.au bob@acme.au carol@acme.au" {
		t.Fatalf("emails went to %q", got)
	}
	if s := m.Status(); !strings.Contains(s.LastError, "approvers: dave@acme.au") {
		t.Errorf("nobody was told that the request cannot be decided: %+v", s)
	}
}

func TestEmailProblemsAreLoggedAndDoNotStopOtherEmails(t *testing.T) {
	ask := audit.Event{Action: "access.break_glass_invoked", Outcome: "success", ActorEmail: "op@acme.au", TargetName: "syd-prod-01", Reason: "Outage"}
	failures := func(t *testing.T, logger *audit.Logger) []audit.Event {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			events, err := logger.Query(context.Background(), audit.QueryFilter{Action: "notify.email_failed", Limit: 10}, true)
			if err != nil {
				t.Fatal(err)
			}
			if len(events) > 0 {
				return events
			}
			if time.Now().After(deadline) {
				t.Fatal("the failure was not logged")
			}
		}
	}

	t.Run("one address refused", func(t *testing.T) {
		r, trust := startRelay(t, true)
		r.refuse = "bob@acme.au"
		m, logger := newTestMailer(t, r, trust)
		m.HandleAuditEvent(ask)
		if ev := failures(t, logger)[0]; !strings.Contains(ev.Reason, "no such person") || ev.Details["emails"] != float64(1) {
			t.Errorf("logged %+v", ev)
		}
		if strings.Join(r.to, " ") != "carol@acme.au" || m.Status().SentCount != 1 {
			t.Errorf("the other approver should get one email, got %q", r.to)
		}
	})
	t.Run("no encryption offered", func(t *testing.T) {
		r, trust := startRelay(t, false)
		m, logger := newTestMailer(t, r, trust)
		m.HandleAuditEvent(ask)
		if ev := failures(t, logger)[0]; !strings.Contains(ev.Reason, "STARTTLS") {
			t.Errorf("logged %+v", ev)
		}
		if sent := strings.Join(r.plain, " "); strings.Contains(sent, "AUTH") || strings.Contains(sent, "MAIL") {
			t.Errorf("sent without encryption: %q", sent)
		}
	})
	t.Run("certificate not trusted", func(t *testing.T) {
		r, _ := startRelay(t, true)
		m, logger := newTestMailer(t, r, &tls.Config{})
		m.HandleAuditEvent(ask)
		if ev := failures(t, logger)[0]; !strings.Contains(ev.Reason, "certificate") || r.login != "" {
			t.Errorf("logged %+v, sign-in %q", ev, r.login)
		}
	})
}

func TestARefusedAddressDoesNotHoldUpOtherEmails(t *testing.T) {
	r, trust := startRelay(t, true)
	r.refuse = "bob@acme.au"
	m, _ := newTestMailer(t, r, trust)
	m.cfg.Retries = []time.Duration{time.Minute}
	started := time.Now()
	for range 3 {
		m.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success", ActorEmail: "op@acme.au", TargetName: "syd-prod-01"})
	}
	m.Close()
	if took := time.Since(started); took > 5*time.Second || len(r.to) != 3 {
		t.Errorf("%d of 3 emails to the working address arrived, in %v", len(r.to), took)
	}
	if got := strings.Count(strings.Join(r.asked, " "), "bob@acme.au"); got != 3 {
		t.Errorf("a permanent refusal should not be tried again, but the relay was asked %d times for 3 events", got)
	}
}

func TestAnEmailThatIsPutOffIsTriedAgain(t *testing.T) {
	r, trust := startRelay(t, true)
	r.busy = 1
	m, _ := newTestMailer(t, r, trust)
	m.HandleAuditEvent(audit.Event{Action: "access.denied", Outcome: "success", ActorEmail: "bob@acme.au", TargetName: "syd-prod-01", Details: map[string]any{"requester_email": "op@acme.au"}})
	m.Close()
	if strings.Join(r.to, " ") != "op@acme.au" || m.Status().FailedCount != 0 {
		t.Errorf("sent to %q, status %+v", r.to, m.Status())
	}
}

// While the relay cannot take an email, the console must not look as if all was well.
func TestEmailsThatWaitAreShown(t *testing.T) {
	r, trust := startRelay(t, true)
	r.busy = 1
	m, _ := newTestMailer(t, r, trust)
	m.cfg.Retries = []time.Duration{time.Second}
	m.HandleAuditEvent(audit.Event{Action: "access.denied", Outcome: "success", ActorEmail: "bob@acme.au", TargetName: "syd-prod-01", Details: map[string]any{"requester_email": "op@acme.au"}})
	for deadline := time.Now().Add(20 * time.Second); m.Status().Waiting == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if s := m.Status(); s.Waiting != 1 || s.LastError == "" || s.FailedCount != 0 {
		t.Errorf("while it waits: %+v", s)
	}
	m.Close()
	if s := m.Status(); s.Waiting != 0 || s.LastError != "" || s.SentCount != 1 {
		t.Errorf("afterwards: %+v", s)
	}
}

func TestStoppingDoesNotWaitForASilentRelay(t *testing.T) {
	r, trust := startRelay(t, true)
	r.silent = true
	m, _ := newTestMailer(t, r, trust)
	m.drain = 300 * time.Millisecond
	m.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success", ActorEmail: "op@acme.au", TargetName: "syd-prod-01"})
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	m.Close()
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("stopping took %v", took)
	}
}

// The server closes the mailer and then the database, as main does.
func TestAFailureAtShutdownIsLogged(t *testing.T) {
	r, _ := startRelay(t, true)
	r.silent = true
	file := filepath.Join(t.TempDir(), "x.db")
	st, err := store.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMailer(MailConfig{Addr: r.addr, From: "s@acme.au"}, audit.NewLogger(st, nil), func(context.Context) ([]auth.User, error) {
		return []auth.User{{Email: "bob@acme.au", Role: auth.RoleApprover, Enabled: true}}, nil
	})
	m.drain = 50 * time.Millisecond
	m.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success", ActorEmail: "op@acme.au"})
	m.Close()
	_ = st.Close()
	if st, err = store.Open(file); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	events, err := audit.NewLogger(st, nil).Query(context.Background(), audit.QueryFilter{Action: "notify.email_failed", Limit: 1}, true)
	if err != nil || len(events) != 1 {
		t.Errorf("the failed email is not in the audit log: %v %v", events, err)
	}
}
