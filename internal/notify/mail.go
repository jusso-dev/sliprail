package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// MailConfig describes the organisation's own mail relay.
type MailConfig struct {
	Addr     string // host and port
	From     string
	Username string // empty if the relay does not need a sign-in
	Password string
	Security string // starttls (the default), tls, or off
	BaseURL  string

	TLS     *tls.Config     // for tests
	Retries []time.Duration // waits between attempts; nil means the default
}

// MailStatus is what the console shows about email.
type MailStatus struct {
	Configured  bool   `json:"configured"`
	Relay       string `json:"relay,omitempty"`
	SentCount   int64  `json:"sent_count"`
	FailedCount int64  `json:"failed_count"`
	Waiting     int64  `json:"waiting_count"` // emails that will be tried again
	LastSentAt  string `json:"last_sent_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

// Mailer emails approvers when someone asks for access, and tells people what was decided about their request.
type Mailer struct {
	cfg    MailConfig
	audit  *audit.Logger
	people func(context.Context) ([]auth.User, error)

	queue  chan audit.Event
	stop   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	close  sync.Once

	drain    time.Duration // how long Close waits for emails to go
	retries  sync.WaitGroup
	retrying chan struct{} // limits how many events are being tried again

	mu      sync.Mutex
	stopped bool // nothing is taken from the queue any more
	status  MailStatus
}

const (
	mailTimeout     = 30 * time.Second
	mailDrainPeriod = 8 * time.Second
)

// NewMailer starts sending email. Without an address it does nothing.
func NewMailer(cfg MailConfig, auditLog *audit.Logger, people func(context.Context) ([]auth.User, error)) *Mailer {
	if cfg.Retries == nil {
		cfg.Retries = []time.Duration{2 * time.Second, 15 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute}
	}
	m := &Mailer{cfg: cfg, audit: auditLog, people: people, queue: make(chan audit.Event, 256), stop: make(chan struct{}), done: make(chan struct{}), retrying: make(chan struct{}, 256), drain: mailDrainPeriod,
		status: MailStatus{Configured: cfg.Addr != "", Relay: cfg.Addr}}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	if cfg.Addr == "" {
		close(m.done)
		return m
	}
	go func() {
		defer close(m.done)
		for {
			select {
			case ev := <-m.queue:
				m.handle(ev)
			case <-m.stop:
				for {
					select {
					case ev := <-m.queue:
						m.handle(ev)
					default:
						m.mu.Lock()
						m.stopped = len(m.queue) == 0
						done := m.stopped
						m.mu.Unlock()
						if done {
							return
						}
					}
				}
			}
		}
	}()
	return m
}

// HandleAuditEvent queues the events that people are emailed about. It never waits.
func (m *Mailer) HandleAuditEvent(ev audit.Event) {
	if ev.Outcome != "success" || !strings.HasPrefix(ev.Action, "access.") {
		return
	}
	m.mu.Lock()
	lost := errStopped
	if !m.stopped {
		select {
		case m.queue <- ev:
			lost = nil
		default:
			lost = errors.New("too many emails are waiting")
		}
	}
	m.mu.Unlock()
	if lost != nil {
		m.failed(ev, 0, lost)
	}
}

// Close tries waiting emails once more, for a few seconds. Those that do not go are in the audit log.
func (m *Mailer) Close() {
	m.close.Do(func() {
		close(m.stop)
		timer := time.AfterFunc(m.drain, m.cancel)
		<-m.done
		m.retries.Wait()
		timer.Stop()
		m.cancel()
	})
}

// Status reports what has been sent.
func (m *Mailer) Status() MailStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

type email struct{ to, subject, body string }

// handle sends the emails for an event. Any that must be tried again do not hold up the next event.
func (m *Mailer) handle(ev audit.Event) {
	emails, err := m.compose(m.ctx, ev)
	if err != nil {
		m.failed(ev, 0, err)
		return
	}
	emails, err = m.attempt(ev, emails)
	if len(emails) == 0 {
		return
	}
	select {
	case m.retrying <- struct{}{}:
	default:
		m.failed(ev, len(emails), err)
		return
	}
	waiting := len(emails)
	m.waits(waiting, err)
	m.retries.Go(func() {
		defer func() { <-m.retrying }()
		defer func() { m.waits(-waiting, nil) }()
		for _, wait := range m.cfg.Retries {
			select {
			case <-time.After(wait):
			case <-m.stop: // the last chance
			}
			if emails, err = m.attempt(ev, emails); len(emails) == 0 {
				return
			}
			m.waits(len(emails)-waiting, err)
			waiting = len(emails)
			if m.stopping() {
				break
			}
		}
		m.failed(ev, len(emails), err)
	})
}

func (m *Mailer) stopping() bool {
	select {
	case <-m.stop:
		return true
	default:
		return false
	}
}

// attempt sends some emails and returns those worth trying again. A relay that refuses one for good is not asked
// a second time.
func (m *Mailer) attempt(ev audit.Event, emails []email) (again []email, err error) {
	if len(emails) == 0 {
		return nil, nil
	}
	again, refused, sent, err := m.send(m.ctx, emails)
	m.mu.Lock()
	m.status.SentCount += int64(sent)
	if sent > 0 {
		m.status.LastSentAt, m.status.LastError = store.FormatTime(store.NowUTC()), ""
	}
	m.mu.Unlock()
	if len(refused) > 0 {
		m.failed(ev, len(refused), err)
	}
	return again, err
}

// waits notes how many more emails wait for the relay, or fewer, and why.
func (m *Mailer) waits(more int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Waiting += int64(more)
	if err != nil {
		m.status.LastError = err.Error()
	}
}

// failed notes that some emails were not sent. It returns once that is in the audit log, so that nothing is lost
// when the server stops.
func (m *Mailer) failed(ev audit.Event, count int, err error) {
	log.Printf("email about %s was not sent: %v", ev.Action, err)
	m.mu.Lock()
	m.status.FailedCount += int64(max(count, 1))
	m.status.LastError = err.Error()
	m.mu.Unlock()
	if m.audit != nil {
		_, _ = m.audit.Record(context.Background(), audit.Entry{Action: "notify.email_failed", Outcome: "failed", Severity: "medium",
			ActorEmail: "system:mail", ActorRole: "system", GrantID: ev.GrantID, TargetID: ev.TargetID, TargetName: ev.TargetName,
			Reason: err.Error(), Details: map[string]any{"event": ev.Action, "emails": count}})
	}
}

// compose writes the emails for an event. Most events have none.
func (m *Mailer) compose(ctx context.Context, ev audit.Event) ([]email, error) {
	text := func(key string) string { s, _ := ev.Details[key].(string); return s }
	number := func(key string) int {
		switch n := ev.Details[key].(type) {
		case float64:
			return int(n)
		case int:
			return n
		}
		return 0
	}
	facts := func(extra ...string) string {
		var b strings.Builder
		row := func(label, value string) {
			if value != "" {
				fmt.Fprintf(&b, "%-10s%s\n", label+":", oneLine(value))
			}
		}
		for i := 0; i+1 < len(extra); i += 2 {
			row(extra[i], extra[i+1])
		}
		row("Ticket", ev.TicketRef)
		if n := number("duration_minutes"); n > 0 {
			row("Duration", fmt.Sprintf("%d minutes", n))
		}
		return b.String()
	}
	link := strings.TrimRight(m.cfg.BaseURL, "/") + "/?tab=requests"
	target := ev.TargetName

	switch ev.Action {
	case "access.requested":
		if approved, _ := ev.Details["auto_approved"].(bool); approved {
			return nil, nil
		}
		extra := []string{"Reason", ev.Reason}
		if n := number("approvals_required"); n > 1 {
			extra = append(extra, "Needs", fmt.Sprintf("%d approvals", n))
		}
		return m.toApprovers(ctx, []string{ev.ActorEmail}, text("approvers"), "Access request: "+ev.ActorEmail+" wants "+target,
			ev.ActorEmail+" is asking for access to "+target+".\n\n"+facts(extra...)+"\nApprove or deny it: "+link+"\n")
	case "access.request_waiting":
		requester := text("requester_email")
		extra := []string{"Reason", ev.Reason, "Asked at", localTime(text("requested_at"))}
		waits := "nobody has decided yet"
		if number("approvals_count") > 0 {
			waits = "it needs another approval"
		}
		if n := number("approvals_required"); n > 1 {
			extra = append(extra, "Has", fmt.Sprintf("%d of %d approvals", number("approvals_count"), n))
		}
		return m.toApprovers(ctx, append(strings.Fields(text("approved_by")), requester), text("approvers"), "Still waiting: "+requester+" wants "+target,
			requester+" has asked for access to "+target+", and "+waits+".\n\n"+facts(extra...)+"\nApprove or deny it: "+link+"\n")
	case "access.review_waiting":
		requester := text("requester_email")
		return m.toReviewers(ctx, requester, "Not reviewed yet: emergency access by "+requester+" to "+target,
			requester+" used break-glass access to "+target+", and nobody has reviewed it yet.\n\n"+
				facts("Reason", ev.Reason, "Used at", localTime(text("requested_at")))+"\nReview it: "+link+"\n")
	case "access.break_glass_invoked":
		return m.toReviewers(ctx, ev.ActorEmail, "Emergency access used: "+ev.ActorEmail+" on "+target,
			ev.ActorEmail+" used break-glass access to "+target+". It did not need approval, and someone must review it.\n\n"+
				facts("Reason", ev.Reason)+"\nReview it: "+link+"\n")
	case "access.approved":
		if strings.EqualFold(text("requester_email"), ev.ActorEmail) {
			return nil, nil
		}
		return toPerson(text("requester_email"), "Approved: access to "+target,
			ev.ActorEmail+" approved your access to "+target+".\n\n"+facts("Note", ev.Reason, "Ends", localTime(text("expires_at")))+"\nConnect: "+link+"\n"), nil
	case "access.denied":
		return toPerson(text("requester_email"), "Denied: access to "+target,
			ev.ActorEmail+" denied your request for access to "+target+".\n\n"+facts("Reason", ev.Reason)+"\n"+link+"\n"), nil
	case "access.revoked":
		return toPerson(text("requester_email"), "Access ended: "+target,
			ev.ActorEmail+" ended your access to "+target+". Any open session has been closed.\n\n"+facts("Reason", ev.Reason)+"\n"+link+"\n"), nil
	}
	return nil, nil
}

// localTime writes a time the way people read it, or nothing if there is none.
func localTime(text string) string {
	t, err := store.ParseTime(text)
	if err != nil || t.IsZero() {
		return ""
	}
	return t.In(store.ReportZone).Format("2 Jan 2006 15:04 MST")
}

func toPerson(to, subject, body string) []email {
	if to == "" {
		return nil
	}
	return []email{{to, subject, body}}
}

// toApprovers writes to everyone who can decide a request, except for the person who made it and those who have approved it. The
// list has the target's own approvers, and is empty if everyone with the role can decide.
func (m *Mailer) toApprovers(ctx context.Context, except []string, list, subject, body string) ([]email, error) {
	emails, err := m.toEveryone(ctx, except, subject, body+"\nYou get this email because you can approve requests in Sliprail.\n", func(p auth.User) bool {
		return p.CanApprove() && pam.IsPrincipalAllowed(list, p.Email, p.Groups...)
	})
	if err != nil || len(emails) > 0 {
		return emails, err
	}
	if list != "" {
		return nil, fmt.Errorf("no account can approve requests for this target (approvers: %s)", list)
	}
	return nil, errors.New("nobody else can approve requests")
}

// toReviewers writes to everyone who should review emergency access, except for the person who used it. Auditors can do that too,
// but hear about it only if nobody else is left.
func (m *Mailer) toReviewers(ctx context.Context, except, subject, body string) ([]email, error) {
	for _, can := range []func(auth.User) bool{
		func(p auth.User) bool { return p.CanApprove() },
		func(p auth.User) bool { return p.Role == auth.RoleAuditor },
	} {
		emails, err := m.toEveryone(ctx, []string{except}, subject, body+"\nYou get this email because you can review emergency access in Sliprail.\n", can)
		if err != nil || len(emails) > 0 {
			return emails, err
		}
	}
	return nil, errors.New("nobody else can review emergency access")
}

func (m *Mailer) toEveryone(ctx context.Context, except []string, subject, body string, who func(auth.User) bool) ([]email, error) {
	people, err := m.people(ctx)
	if err != nil {
		return nil, fmt.Errorf("find approvers: %w", err)
	}
	var emails []email
	for _, p := range people {
		if p.Enabled && who(p) && !slices.ContainsFunc(except, func(e string) bool { return strings.EqualFold(e, p.Email) }) {
			emails = append(emails, email{p.Email, subject, body})
		}
	}
	return emails, nil
}

// send delivers what it can. It returns the emails that may work later, those that the relay refuses for good,
// and the last problem.
func (m *Mailer) send(ctx context.Context, emails []email) (again, refused []email, sent int, err error) {
	client, err := m.connect(ctx)
	if err != nil {
		return emails, nil, 0, err
	}
	defer client.Close()
	defer context.AfterFunc(ctx, func() { _ = client.Close() })()
	for i, e := range emails {
		sendErr := m.sendOne(client, e)
		if sendErr == nil {
			sent++
			continue
		}
		err = sendErr
		var reply *textproto.Error
		if errors.As(sendErr, &reply) && reply.Code >= 500 || errors.Is(sendErr, errBadAddress) {
			refused = append(refused, e)
		} else {
			again = append(again, e)
		}
		if resetErr := client.Reset(); resetErr != nil { // the connection is gone
			return append(again, emails[i+1:]...), refused, sent, err
		}
	}
	_ = client.Quit()
	return again, refused, sent, err
}

var errBadAddress = errors.New("not an email address")

func (m *Mailer) connect(ctx context.Context) (*smtp.Client, error) {
	host, _, err := net.SplitHostPort(m.cfg.Addr)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if m.cfg.TLS != nil {
		tlsConfig = m.cfg.TLS.Clone()
	}
	tlsConfig.ServerName = host

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if m.cfg.Security == "tls" {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", m.cfg.Addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", m.cfg.Addr)
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(mailTimeout))
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) // a relay that has gone silent must not delay stopping
	defer stop()
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	fail := func(err error) (*smtp.Client, error) {
		_ = client.Close()
		return nil, err
	}
	if m.cfg.Security != "tls" && m.cfg.Security != "off" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fail(errors.New("the mail relay does not offer STARTTLS, so nothing was sent"))
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fail(err)
		}
	}
	if m.cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, host)); err != nil {
			return fail(fmt.Errorf("sign in to the mail relay: %w", err))
		}
	}
	return client, nil
}

func (m *Mailer) sendOne(client *smtp.Client, e email) error {
	to, err := mail.ParseAddress(e.to)
	if err != nil {
		return fmt.Errorf("%q is %w", oneLine(e.to), errBadAddress)
	}
	message, err := m.format(*to, e)
	if err != nil {
		return err
	}
	if err := client.Mail(m.cfg.From); err != nil {
		return err
	}
	if err := client.Rcpt(to.Address); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(message); err != nil {
		return err
	}
	return w.Close()
}

func (m *Mailer) format(to mail.Address, e email) ([]byte, error) {
	from := mail.Address{Name: "Sliprail", Address: m.cfg.From}
	_, domain, _ := strings.Cut(m.cfg.From, "@")
	var b bytes.Buffer
	for _, header := range [][2]string{
		{"From", from.String()},
		{"To", (&mail.Address{Address: to.Address}).String()},
		{"Subject", mime.QEncoding.Encode("utf-8", oneLine(e.subject))},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", "<" + uuid.NewString() + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", header[0], header[1])
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := io.WriteString(w, strings.ReplaceAll(e.body, "\n", "\r\n")); err != nil {
		return nil, err
	}
	return b.Bytes(), w.Close()
}

// oneLine keeps text that people typed from adding lines or headers to an email.
func oneLine(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ' ' || r == '\u2028' || r == '\u2029' }), " ")
}

// handleTest sends the signed-in admin an email, so that they can see that the settings work.
func (m *Mailer) handleTest(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	if m.cfg.Addr == "" {
		api.WriteError(w, http.StatusBadRequest, "SLIPRAIL_SMTP_ADDR is not set")
		return
	}
	_, _, sent, err := m.send(r.Context(), []email{{u.Email, "Sliprail can send email", "This is a test from Sliprail.\n\nApprovers will be emailed when someone asks for access.\n"}})
	if sent == 0 {
		api.WriteError(w, http.StatusBadGateway, "The email was not sent: "+err.Error())
		return
	}
	if m.audit != nil {
		_, _ = m.audit.Record(r.Context(), audit.Entry{Action: "notifications.tested", Outcome: "success", Severity: "info",
			ActorID: u.ID, ActorEmail: u.Email, ActorRole: string(u.Role), ClientIP: auth.ClientIP(r), Details: map[string]any{"format": "email"}})
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"sent": true, "to": u.Email})
}
