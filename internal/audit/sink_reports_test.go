package audit

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func eventsOf(t *testing.T, l *Logger, action string) []Event {
	t.Helper()
	events, err := l.Query(context.Background(), QueryFilter{Action: action, Limit: 5000}, true)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// The end of the log was removed, and the SIEM cannot be reached. The server is restarted a few times. One change of the history must be
// one critical event, and not one for each restart.
func TestHistoryChangedIsLoggedOnceAndNotAfterEachRestart(t *testing.T) {
	siem := startSIEM(t)
	st, l := openLog(t)
	logEvents(t, l, "a", "b", "c", "d", "e")
	sink := siem.sink("/")
	l.SetSink(sink)
	waitFor(t, "all five", func() bool { return len(siem.has()) == 5 })
	sink.Close()
	if _, err := st.DB().Exec(`DELETE FROM audit_events WHERE seq > 2`); err != nil {
		t.Fatal(err)
	}
	siem.down.Store(true)
	for range 4 {
		l = NewLogger(st, nil)
		sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL + "/", FlushInterval: time.Hour, ShutdownTimeout: 50 * time.Millisecond, HTTPClient: siem.Client()})
		l.SetSink(sink)
		flushTimes(t, sink, 1)
		sink.Close()
	}
	if events := eventsOf(t, l, "audit.history_changed"); len(events) != 1 {
		t.Errorf("the history changed once, but after 4 restarts there are %d critical events about it", len(events))
	}
}

// The SIEM answers 400 to everything, for example because its table does not exist yet. Then somebody puts that right. The SIEM has
// every event, but the log says for ever that some are only in the audit log.
func TestReportDoesNotSayThatTheSIEMLacksEventsThatItHas(t *testing.T) {
	siem := startSIEM(t)
	siem.refusesAll.Store(true)
	_, l := openLog(t)
	logEvents(t, l, "a", "b", "c")
	sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, FlushInterval: time.Hour, HTTPClient: siem.Client()})
	l.SetSink(sink)
	defer sink.Close()
	flushTimes(t, sink, 2)
	siem.refusesAll.Store(false)
	flushTimes(t, sink, 2)
	h := l.SinkHealth()
	for _, ev := range eventsOf(t, l, "audit.siem_refused") {
		if h.DroppedCount == 0 && strings.Contains(ev.Reason, "They are only in the audit log") {
			t.Errorf("the SIEM has %v and refused_count is %d, but event %d says %q %v", siem.has(), h.DroppedCount, ev.Seq, ev.Reason, ev.Details)
		}
	}
}

// The SIEM takes only the kinds of events that it knows, and does not know audit.siem_refused. That event shows whether the
// SIEM takes anything. One refused event must not stop sessions for good, and must not add events for each one that the SIEM takes.
func TestSIEMThatDoesNotTakeTheReportAboutRefusedEvents(t *testing.T) {
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("odd.event")) || bytes.Contains(body, []byte("audit.siem_refused")) {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer siem.Close()
	_, l := openLog(t)
	sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, Required: true, FlushInterval: time.Hour, ShutdownTimeout: time.Second})
	l.SetSink(sink)
	defer sink.Close()
	logEvents(t, l, "odd.event")
	flushTimes(t, sink, 1)
	open := 0
	for range 20 {
		logEvents(t, l, "good.event")
		flushTimes(t, sink, 2)
		if !l.IsSinkDegraded() {
			open++
		}
	}
	h := l.SinkHealth()
	if reports := len(eventsOf(t, l, "audit.siem_refused")); open == 0 || reports > 5 {
		t.Errorf("the SIEM took 20 of 20 good events after 1 refused one, but sessions were possible after %d of them; %d events audit.siem_refused; refused=%d last_error=%q", open, reports, h.DroppedCount, h.LastError)
	}
}
