package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Teams cannot be reached for a while. The alert about emergency access must still get there. An alert that never does must be
// in the audit log, and must not start another one.
func TestAlertsAfterAnOutage(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	var mu sync.Mutex
	var got []string
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Header.Get("X-Sliprail-Event"))
	}))
	defer endpoint.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "hook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger := audit.NewLogger(st, nil)
	d := NewDispatcher(Config{Endpoint: endpoint.URL, Events: []string{"*"}, Retries: []time.Duration{200 * time.Millisecond, 200 * time.Millisecond, 200 * time.Millisecond}}, ledger)
	defer d.Close()
	ledger.AddListener(d.HandleAuditEvent)
	wait := func(what string, done func(Status) bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !done(d.Status()); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("never happened: %s: %+v", what, d.Status())
			}
		}
	}
	record := func(action string) {
		t.Helper()
		if _, err := ledger.Record(context.Background(), audit.Entry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}

	record("access.break_glass_invoked")
	wait("it waits", func(s Status) bool { return s.WaitingCount == 1 && s.LastError != "" && s.FailedCount == 0 })
	down.Store(false)
	record("session.killed") // does not wait for the first one
	wait("both are sent", func(s Status) bool { return s.SentCount == 2 && s.WaitingCount == 0 && s.LastError == "" })

	down.Store(true)
	record("session.policy_killed")
	wait("it gives up", func(s Status) bool { return s.FailedCount == 1 && s.WaitingCount == 0 })
	time.Sleep(300 * time.Millisecond)
	events, err := ledger.Query(context.Background(), audit.QueryFilter{Action: "notify.webhook_failed"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Details["event"] != "session.policy_killed" || events[0].Details["attempts"] != float64(12) {
		t.Errorf("the audit log says %+v", events)
	}
	if s := d.Status(); s.FailedCount != 1 {
		t.Errorf("%+v", s)
	}
}

// The server stops while an alert waits. It gets one more chance, and is then in the audit log.
func TestAlertThatWaitsWhenTheServerStops(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer endpoint.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "hook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger := audit.NewLogger(st, nil)
	d := NewDispatcher(Config{Endpoint: endpoint.URL, Retries: []time.Duration{time.Hour}}, ledger)
	d.HandleAuditEvent(audit.Event{Action: "access.break_glass_invoked", Outcome: "success"})
	for deadline := time.Now().Add(20 * time.Second); d.Status().WaitingCount == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	d.Close()
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("stopping took %v", took)
	}
	if events, err := ledger.Query(context.Background(), audit.QueryFilter{Action: "notify.webhook_failed"}, true); err != nil || len(events) != 1 {
		t.Errorf("%d entries: %v", len(events), err)
	}
}
