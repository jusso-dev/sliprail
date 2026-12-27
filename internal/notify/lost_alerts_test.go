package notify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func openTestLog(t *testing.T) (*store.Store, *audit.Logger) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, audit.NewLogger(st, nil)
}

// silentEndpoint accepts requests and never answers, like an address behind a firewall that drops packets.
func silentEndpoint(t *testing.T) *httptest.Server {
	t.Helper()
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(stop); srv.Close() })
	return srv
}

// loggedAsFailed returns the IDs of the alerts that the audit log says did not get through.
func loggedAsFailed(t *testing.T, l *audit.Logger) []string {
	t.Helper()
	events, err := l.Query(context.Background(), audit.QueryFilter{Action: "notify.webhook_failed", Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ev := range events {
		ids = append(ids, fmt.Sprint(ev.Details["event_id"]))
	}
	return ids
}

// Teams does not answer. Five alerts come in, and the server is restarted. Each of them must be in the audit log.
func TestQueuedAlertsAreLoggedWhenTheServerStops(t *testing.T) {
	_, l := openTestLog(t)
	d := NewDispatcher(Config{Endpoint: silentEndpoint(t).URL, ShutdownTimeout: 500 * time.Millisecond}, l)
	for i := range 5 {
		d.HandleAuditEvent(audit.Event{EventID: fmt.Sprintf("alert-%d", i), Action: "access.break_glass_invoked", Outcome: "success"})
	}
	time.Sleep(100 * time.Millisecond)
	before := d.Status()
	d.Close()
	if got := loggedAsFailed(t, l); len(got) != 5 {
		t.Errorf("5 alerts were not sent, but the audit log has only %v; status before the stop: waiting=%d failed=%d dropped=%d; after: %+v", got, before.WaitingCount, before.FailedCount, before.DroppedCount, d.Status())
	}
}

// Teams does not answer, and more alerts come than fit into the queue. The one about emergency access must be in the audit log.
func TestAlertThatDoesNotFitIntoTheQueueIsLogged(t *testing.T) {
	_, l := openTestLog(t)
	d := NewDispatcher(Config{Endpoint: silentEndpoint(t).URL, ShutdownTimeout: 200 * time.Millisecond}, l)
	defer d.Close()
	for i := range 1000 {
		d.HandleAuditEvent(audit.Event{EventID: fmt.Sprintf("noise-%d", i), Action: "cli.ticket_verify_denied", Outcome: "denied"})
	}
	d.HandleAuditEvent(audit.Event{EventID: "emergency", Action: "access.break_glass_invoked", Outcome: "success"})
	if got := loggedAsFailed(t, l); !slices.Contains(got, "emergency") {
		s := d.Status()
		t.Errorf("the alert about emergency access is gone, and the audit log says nothing: logged=%v waiting=%d failed=%d dropped=%d last_error=%q", got, s.WaitingCount, s.FailedCount, s.DroppedCount, s.LastError)
	}
}

// A gateway in front of the endpoint answers with a redirect that Go cannot parse, and repeats the address in it. The error of
// an alert is in the audit log for ever, and goes to the SIEM.
func TestAlertErrorsDoNotShowTheAddress(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://login.example.test:port/?next="+r.URL.String())
		w.WriteHeader(http.StatusFound)
	}))
	defer endpoint.Close()
	_, l := openTestLog(t)
	d := NewDispatcher(Config{Endpoint: endpoint.URL + "/services/SECRET_PATH?sig=SECRET_TOKEN", Retries: []time.Duration{}}, l)
	d.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success"})
	d.Close()
	events, err := l.Query(context.Background(), audit.QueryFilter{Action: "notify.webhook_failed"}, true)
	if err != nil || len(events) != 1 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	if strings.Contains(events[0].Reason, "SECRET") {
		t.Errorf("the audit log says: %s", events[0].Reason)
	}
	if s := d.Status(); strings.Contains(s.LastError, "SECRET") {
		t.Errorf("/api/v1/notifications/status says: %s", s.LastError)
	}
}

// The relay was busy, and works again. An email waits for its next try when the server is restarted. It must get one more try.
func TestEmailThatWaitsGetsALastTryWhenTheServerStops(t *testing.T) {
	r, trust := startRelay(t, true)
	r.busy = 1
	m, l := newTestMailer(t, r, trust)
	m.cfg.Retries = []time.Duration{15 * time.Minute}
	m.HandleAuditEvent(audit.Event{Action: "access.denied", Outcome: "success", ActorEmail: "bob@acme.au", TargetName: "syd-prod-01", Details: map[string]any{"requester_email": "op@acme.au"}})
	for deadline := time.Now().Add(20 * time.Second); m.Status().Waiting == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	m.Close()
	took := time.Since(start)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.to) != 1 || took > 2*time.Second {
		events, _ := l.Query(context.Background(), audit.QueryFilter{Action: "notify.email_failed"}, true)
		t.Errorf("the relay works, but got %d of 1 emails (asked %d times); stopping took %v; logged as failed: %d", len(r.to), len(r.asked), took.Round(10*time.Millisecond), len(events))
	}
}

type mailedPAM struct {
	svc    *pam.Service
	mailer *Mailer
	relay  *fakeRelay
	people map[string]*auth.User
	target pam.Target
	now    time.Time
}

func newMailedPAM(t *testing.T, approvals int, keep func(auth.User) bool) *mailedPAM {
	t.Helper()
	ctx := context.Background()
	st, l := openTestLog(t)
	accounts := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}, l)
	if err := accounts.SeedDemoUsers(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := accounts.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e := &mailedPAM{svc: pam.NewService(st, l, false, nil), people: map[string]*auth.User{}, now: time.Date(2026, 8, 1, 9, 0, 0, 0, time.UTC)}
	for i := range all {
		e.people[string(all[i].Role)] = &all[i]
	}
	e.svc.SetClock(func() time.Time { return e.now })
	yes, no := true, false
	if e.target, err = e.svc.CreateTarget(ctx, e.people["admin"], "", pam.TargetInput{Name: "syd-01", Protocol: pam.ProtocolSSH, Environment: pam.EnvProduction, Hostname: "10.0.0.1", Port: 22,
		MaxDurationMinutes: 60, RequireApproval: &yes, ApprovalsRequired: approvals, RequireTicket: &no, AllowBreakGlass: &yes}); err != nil {
		t.Fatal(err)
	}
	relay, trust := startRelay(t, true)
	e.relay = relay
	e.mailer = NewMailer(MailConfig{Addr: relay.addr, From: "sliprail@acme.au", TLS: trust, Retries: []time.Duration{time.Millisecond}}, l, func(ctx context.Context) ([]auth.User, error) {
		users, err := accounts.ListUsers(ctx)
		return slices.DeleteFunc(users, func(u auth.User) bool { return !keep(u) }), err
	})
	t.Cleanup(e.mailer.Close)
	l.AddListener(e.mailer.HandleAuditEvent)
	return e
}

// Two people must approve. One has. The reminder must not ask that person again, and must not say that nobody has decided.
func TestReminderAfterOneOfTwoApprovals(t *testing.T) {
	ctx := context.Background()
	e := newMailedPAM(t, 2, func(auth.User) bool { return true })
	req, err := e.svc.CreateRequest(ctx, e.people["operator"], "", pam.CreateRequestInput{TargetID: e.target.ID, DurationMinutes: 15, Reason: "Patch the kernel"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ApproveRequest(ctx, e.people["approver"], "", req.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(31 * time.Minute)
	if n, err := e.svc.RemindAboutWaiting(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	_, again := e.svc.ApproveRequest(ctx, e.people["approver"], "", req.ID, "ok")
	e.mailer.Close()
	for i, to := range e.relay.to {
		if to == e.people["approver"].Email && strings.HasPrefix(e.relay.received[i].Header.Get("Subject"), "Still waiting") {
			t.Errorf("%s has approved already, and approving again gives %q, but gets this:\n%s", to, again, e.relay.bodies[i])
		}
	}
}

// The only administrator uses emergency access. An auditor may review that, and is the only one who may, but hears nothing.
func TestAuditorHearsAboutEmergencyAccessIfNobodyElseCanReview(t *testing.T) {
	ctx := context.Background()
	e := newMailedPAM(t, 1, func(u auth.User) bool { return u.Role == auth.RoleAdmin || u.Role == auth.RoleAuditor })
	used, err := e.svc.InvokeBreakGlass(ctx, e.people["admin"], "", pam.CreateRequestInput{TargetID: e.target.ID, DurationMinutes: 15, Reason: "Production is down", TicketRef: "INC-1"})
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(5 * time.Hour)
	if n, err := e.svc.RemindAboutWaiting(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	e.mailer.Close()
	_, own := e.svc.ReviewBreakGlass(ctx, e.people["admin"], "", used.ID, "I checked it")
	_, other := e.svc.ReviewBreakGlass(ctx, e.people["auditor"], "", used.ID, "I checked it")
	if !slices.Contains(e.relay.to, e.people["auditor"].Email) {
		t.Errorf("a review by the administrator gives %v, by the auditor %v, but emails went to %v: %s", own, other, e.relay.to, e.mailer.Status().LastError)
	}
}

// A company connects a SIEM that refuses old events, as many do. Sliprail sends it the whole log, and logs audit.siem_refused, which is a HIGH
// alert, for each 50 events. Teams works, and takes 200 ms for each. An alert about emergency access must still get there.
func TestNewSIEMThatRefusesOldEventsDoesNotHideAlerts(t *testing.T) {
	st, l := openTestLog(t)
	const old = 2_000
	if _, err := st.DB().Exec(`WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?)
		INSERT INTO audit_events (seq, event_id, timestamp, action, outcome, severity, actor_email, reason, details_json, prev_hash, event_hash)
		SELECT i, 'event-' || i, '2025-01-01T00:00:00.000Z', 'session.command', 'success', 'info', 'alice@example.test', 'old', '{}', 'p' || i, 'h' || i FROM c`, old); err != nil {
		t.Fatal(err)
	}
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "2025-01-01T") {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer siem.Close()
	var told atomic.Bool
	teams := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		if r.Header.Get("X-Sliprail-Event") == "access.break_glass_invoked" {
			told.Store(true)
		}
	}))
	defer teams.Close()
	d := NewDispatcher(Config{Endpoint: teams.URL, ShutdownTimeout: 3 * time.Minute}, l)
	l.AddListener(d.HandleAuditEvent)
	sink := audit.NewHTTPSink(audit.SinkConfig{Endpoint: siem.URL, ShutdownTimeout: time.Second})
	start := time.Now()
	l.SetSink(sink)
	defer sink.Close()
	for d.Status().DroppedCount == 0 && (l.SinkHealth().WaitingCount > 0 || l.SinkHealth().DroppedCount == 0) && time.Since(start) < 3*time.Minute {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := l.Record(context.Background(), audit.Entry{Action: "access.break_glass_invoked", Severity: "critical", ActorEmail: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	after := time.Since(start).Round(100 * time.Millisecond)
	d.Close()
	events, err := l.Query(context.Background(), audit.QueryFilter{Action: "audit.siem_refused", Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !told.Load() {
		t.Errorf("emergency access was used %v after the SIEM was connected. Teams never heard. %d alerts about refused events so far; %d alerts sent, %d dropped; logged as failed: %v",
			after, len(events), d.Status().SentCount, d.Status().DroppedCount, loggedAsFailed(t, l))
	} else {
		t.Logf("%d alerts about refused events, %d dropped", len(events), d.Status().DroppedCount)
	}
}

// Requests can still be running when the server stops. An alert that they cause after the last one was sent must be in the audit log.
func TestAlertAfterTheServerStoppedIsLogged(t *testing.T) {
	_, l := openTestLog(t)
	d := NewDispatcher(Config{Endpoint: silentEndpoint(t).URL}, l)
	d.Close()
	d.HandleAuditEvent(audit.Event{EventID: "late", Action: "access.break_glass_invoked", Outcome: "success"})
	if got := loggedAsFailed(t, l); !slices.Equal(got, []string{"late"}) {
		t.Errorf("the audit log has %v", got)
	}
	r, trust := startRelay(t, true)
	m, l := newTestMailer(t, r, trust)
	m.Close()
	m.HandleAuditEvent(audit.Event{Action: "access.denied", Outcome: "success", ActorEmail: "bob@acme.au", Details: map[string]any{"requester_email": "op@acme.au"}})
	if events, err := l.Query(context.Background(), audit.QueryFilter{Action: "notify.email_failed"}, true); err != nil || len(events) != 1 {
		t.Errorf("the audit log has %d events about the email (%v)", len(events), err)
	}
}

// Teams does not answer for a while. Alerts that come in then must not wait for one another, or the queue is full after a few.
func TestEndpointThatDoesNotAnswerDoesNotHoldUpTheQueue(t *testing.T) {
	var back atomic.Bool
	var got atomic.Int64
	stop := make(chan struct{})
	teams := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if back.Load() {
			got.Add(1)
			return
		}
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer teams.Close()
	defer close(stop)
	_, l := openTestLog(t)
	d := NewDispatcher(Config{Endpoint: teams.URL, HTTPClient: &http.Client{Timeout: 100 * time.Millisecond}, Retries: []time.Duration{time.Second, time.Minute}, ShutdownTimeout: 5 * time.Second}, l)
	const alerts = 200
	for i := range alerts {
		d.HandleAuditEvent(audit.Event{EventID: fmt.Sprint(i), Action: "session.killed", Outcome: "success"})
	}
	for deadline := time.Now().Add(10 * time.Second); len(d.ch) > 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d alerts are still in the queue", len(d.ch))
		}
	}
	back.Store(true)
	d.Close() // each gets its last try, and arrives twice if the answer to that comes too late
	if s := d.Status(); got.Load() < alerts || s.SentCount != alerts || s.WaitingCount != 0 || s.FailedCount+s.DroppedCount != 0 {
		t.Errorf("%d of %d alerts got there; %+v", got.Load(), alerts, s)
	}
}
