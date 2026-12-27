package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

func flushTimes(t *testing.T, s *HTTPSink, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for range n {
		if err := s.Flush(ctx); err != nil {
			t.Fatalf("flush: %v", err)
		}
	}
}

// The SIEM refuses as many events in a row as fit into one request, or one less. It must still get the ones after them.
func TestSIEMThatRefusesAFullBatch(t *testing.T) {
	for _, bad := range []int{49, 50} {
		t.Run(fmt.Sprintf("%d refused in a row", bad), func(t *testing.T) {
			siem := startSIEM(t)
			siem.refuses = "odd.event"
			_, l := openLog(t)
			for range bad {
				logEvents(t, l, "odd.event")
			}
			logEvents(t, l, "good.1", "good.2", "good.3")
			sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, Required: true, FlushInterval: time.Hour, HTTPClient: siem.Client()})
			l.SetSink(sink)
			defer sink.Close()
			flushTimes(t, sink, 6)
			h := l.SinkHealth()
			got := siem.has()
			for seq := bad + 1; seq <= bad+3; seq++ {
				if !slices.Contains(got, int64(seq)) {
					t.Errorf("the SIEM does not have event %d, only %v", seq, got)
				}
			}
			if !h.Healthy || h.DroppedCount != int64(bad) || h.WaitingCount != 0 {
				t.Errorf("%+v", h)
			}
		})
	}
}

// The SIEM has everything, but its position could not be saved for a moment. Nothing is left to deliver then, so a later
// delivery cannot be what clears the failure. Otherwise nobody could start a session until something else is logged.
func TestSIEMRecoversFromALockedDatabase(t *testing.T) {
	siem := startSIEM(t)
	path := filepath.Join(t.TempDir(), "audit.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`PRAGMA busy_timeout = 100`); err != nil { // 5000 in the server; only makes the test shorter
		t.Fatal(err)
	}
	l := NewLogger(st, nil)
	logEvents(t, l, "a", "b")

	other, err := store.Open(path) // another process that writes for longer than the busy timeout
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	conn, err := other.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, Required: true, FlushInterval: 20 * time.Millisecond, HTTPClient: siem.Client()})
	l.SetSink(sink)
	defer sink.Close()
	waitFor(t, "the position cannot be saved", func() bool { return !l.SinkHealth().Healthy })
	if _, err := conn.ExecContext(context.Background(), `ROLLBACK`); err != nil {
		t.Fatal(err)
	}

	time.Sleep(time.Second) // 50 polls
	flushTimes(t, sink, 5)
	h := l.SinkHealth()
	var saved int
	if err := st.DB().QueryRow(`SELECT count(*) FROM system_settings WHERE key LIKE 'siem_position:%'`).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if !h.Healthy || saved != 1 {
		t.Errorf("the lock is gone and the SIEM has %v of 2 events, but healthy=%v waiting=%d consecutive_failures=%d saved positions=%d last_error=%q",
			siem.has(), h.Healthy, h.WaitingCount, h.ConsecutiveFailures, saved, h.LastError)
	}
}

// After a restart nobody knows yet whether the SIEM works. Until it has taken something, no session may start.
func TestRequiredSIEMAfterARestartDuringAnOutage(t *testing.T) {
	hang := make(chan struct{})
	for name, answer := range map[string]http.HandlerFunc{
		"the SIEM answers 502": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"the SIEM never answers": func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case <-hang:
			case <-r.Context().Done():
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			siem := httptest.NewServer(answer)
			defer siem.Close()
			st, l := openLog(t)
			logEvents(t, l, "a", "b", "c")
			before := NewHTTPSink(SinkConfig{Endpoint: siem.URL, Required: true, ShutdownTimeout: 200 * time.Millisecond})
			l.SetSink(before)
			before.Close() // the server stops; its last try fails
			if !l.IsSinkDegraded() {
				t.Fatal("the outage was not noticed before the restart")
			}

			l = NewLogger(st, nil)
			after := NewHTTPSink(SinkConfig{Endpoint: siem.URL, Required: true, ShutdownTimeout: 200 * time.Millisecond}) // as in main.go
			l.SetSink(after)
			defer after.Close()
			start := time.Now()
			for !l.IsSinkDegraded() && time.Since(start) < 45*time.Second {
				time.Sleep(10 * time.Millisecond)
			}
			if open := time.Since(start); open > 500*time.Millisecond {
				t.Errorf("3 events wait and the SIEM has taken none, but sessions could start for %.1fs after the restart", open.Seconds())
			}
		})
	}
}

// slowSIEM reads a body at a given speed and only then answers, like a SIEM behind a slow line.
func slowSIEM(t *testing.T, bytesPerSecond int) (srv *httptest.Server, largest *atomic.Int64, taken *atomic.Int64) {
	t.Helper()
	largest, taken = &atomic.Int64{}, &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		largest.Store(max(largest.Load(), int64(len(body))))
		if err != nil {
			return
		}
		select {
		case <-time.After(time.Duration(len(body)) * time.Second / time.Duration(bytesPerSecond)):
		case <-r.Context().Done():
		}
		taken.Add(int64(bytes.Count(body, []byte("\n")))) // it stores them, whether or not Sliprail still waits
	}))
	t.Cleanup(srv.Close)
	return srv, largest, taken
}

// 50 events can be too much for one request within the timeout. Then the next ones must be smaller. The sizes here are a tenth
// of real ones: 100 KB events, and 0.8 s instead of 8 s.
func TestSIEMThatIsTooSlowForAFullBatch(t *testing.T) {
	srv, largest, taken := slowSIEM(t, 4<<20) // one event takes 25 ms, 50 take 1.2 s
	_, l := openLog(t)
	for range 50 {
		if _, err := l.Record(context.Background(), Entry{Action: "auth.rate_limited", ActorEmail: strings.Repeat("x", 100<<10)}); err != nil {
			t.Fatal(err)
		}
	}
	sink := NewHTTPSink(SinkConfig{Endpoint: srv.URL, Required: true, FlushInterval: time.Hour, ShutdownTimeout: time.Millisecond,
		HTTPClient: &http.Client{Timeout: 800 * time.Millisecond}})
	l.SetSink(sink)
	defer sink.Close()
	flushTimes(t, sink, 4)
	if h := l.SinkHealth(); h.WaitingCount == 50 {
		t.Errorf("after 4 tries none of the 50 events counts as sent; largest request %d KB; the SIEM stored %d events; last_error=%q",
			largest.Load()>>10, taken.Load(), h.LastError)
	}
}

// A SIEM or load balancer that answers 413 and closes the connection before it has read the body. The client can then get
// a write error in place of the 413.
func TestSIEMThatHangsUpOnALargeRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var singles atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				if req.ContentLength > 1<<20 {
					_, _ = io.WriteString(c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				singles.Add(1)
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}()
		}
	}()
	_, l := openLog(t)
	for range 50 {
		if _, err := l.Record(context.Background(), Entry{Action: "auth.rate_limited", ActorEmail: strings.Repeat("x", 100<<10)}); err != nil {
			t.Fatal(err)
		}
	}
	sink := NewHTTPSink(SinkConfig{Endpoint: "http://" + ln.Addr().String(), FlushInterval: time.Hour, ShutdownTimeout: time.Millisecond})
	l.SetSink(sink)
	defer sink.Close()
	for i := range 5 {
		flushTimes(t, sink, 1)
		h := l.SinkHealth()
		t.Logf("try %d: healthy=%v waiting=%d last_error=%q", i+1, h.Healthy, h.WaitingCount, h.LastError)
	}
	if h := l.SinkHealth(); h.WaitingCount != 0 {
		t.Errorf("a 413 with an early close was not recognised: %d waiting, last_error=%q", h.WaitingCount, h.LastError)
	}
}

// Someone removes the end of the log. New events then have numbers that the SIEM already has. It must get them all the same,
// and the log must say what happened.
func TestSIEMGetsTheLogAgainIfEventsWereRemoved(t *testing.T) {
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
	l = NewLogger(st, nil) // the server starts again
	logEvents(t, l, "session.started", "session.ended")
	again := NewHTTPSink(SinkConfig{Endpoint: siem.URL + "/", Required: true, FlushInterval: 10 * time.Millisecond, HTTPClient: siem.Client()})
	l.SetSink(again)
	defer again.Close()
	flushTimes(t, again, 3)
	h := l.SinkHealth()
	if got := siem.has(); len(got) < 7 {
		chain, err := l.VerifyChain(context.Background())
		t.Errorf("two new events were logged, but the SIEM still has only %v; healthy=%v waiting=%d (the log itself verifies as valid=%v, err=%v)",
			got, h.Healthy, h.WaitingCount, chain.Valid, err)
	}
}

// Another process, such as "sliprail recover-admin", logs events while the server saves its position again and again. SQLite
// must make one wait for the other. An event that is refused is in no log at all.
func TestAnotherProcessLogsWhileTheSIEMCatchesUp(t *testing.T) {
	for _, c := range []struct {
		name  string
		delay time.Duration
	}{{"a fast SIEM", 0}, {"a SIEM 10 ms away", 10 * time.Millisecond}} {
		t.Run(c.name, func(t *testing.T) {
			siem := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				time.Sleep(c.delay)
			}))
			defer siem.Close()
			path := filepath.Join(t.TempDir(), "audit.db")
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			fillLog(t, st, 30_000)
			l := NewLogger(st, nil)
			sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, FlushInterval: 10 * time.Millisecond, ShutdownTimeout: time.Millisecond})
			l.SetSink(sink)
			defer sink.Close()
			waitFor(t, "the first batch", func() bool { return l.SinkHealth().DeliveredCount > 0 })
			other, err := store.Open(path) // sliprail recover-admin, backup or prune-recordings
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			command := NewLogger(other, nil)
			lost, tried := 0, 0
			var first error
			for start := time.Now(); tried < 500 && time.Since(start) < 8*time.Second; tried++ {
				if _, err := command.Record(context.Background(), Entry{Action: "user.admin_recovered", Severity: "critical"}); err != nil {
					if lost++; first == nil {
						first = err
					}
				}
			}
			t.Logf("%d of %d events were not logged; the SIEM still waits for %d", lost, tried, l.SinkHealth().WaitingCount)
			if lost > 0 {
				t.Errorf("%d of %d events of the other process are in no log: %v", lost, tried, first)
			}
		})
	}
}

// fillLog adds events in one statement. Their hashes are not real, which the sink does not look at.
func fillLog(t *testing.T, st *store.Store, n int) {
	t.Helper()
	if _, err := st.DB().Exec(`WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?)
		INSERT INTO audit_events (seq, event_id, timestamp, action, outcome, severity, actor_email, reason, details_json, prev_hash, event_hash)
		SELECT i, 'event-' || i, '2026-12-27T00:00:00Z', 'session.command', 'success', 'info', 'alice@example.test',
			'a reason of a usual length for a command', '{"command":"systemctl status nginx","n":' || i || '}', 'p' || i, 'h' || i FROM c`, n); err != nil {
		t.Fatal(err)
	}
}

// An error of the HTTP client can quote what the server sent. If a gateway in front of the SIEM sends the address back in a
// redirect that Go cannot parse, its secret path and token must not get into last_error, which needs no sign-in.
func TestSIEMErrorsDoNotShowItsAddress(t *testing.T) {
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://login.example.test:port/?next="+r.URL.String())
		w.WriteHeader(http.StatusFound)
	}))
	defer siem.Close()
	_, l := openLog(t)
	logEvents(t, l, "a")
	sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL + "/hook/SECRET_PATH?sig=SECRET_TOKEN", FlushInterval: time.Hour, HTTPClient: siem.Client()})
	l.SetSink(sink)
	defer sink.Close()
	flushTimes(t, sink, 1)
	if h := l.SinkHealth(); strings.Contains(h.LastError, "SECRET") {
		t.Errorf("last_error=%q", h.LastError)
	}
}

// After a restart it must still be possible to see that the SIEM lacks an event, and which.
func TestRestartRemembersWhatTheSIEMRefused(t *testing.T) {
	siem := startSIEM(t)
	siem.refuses = "odd.event"
	st, l := openLog(t)
	logEvents(t, l, "a", "odd.event", "b")
	sink := siem.sink("/")
	l.SetSink(sink)
	waitFor(t, "one is left out", func() bool { return l.SinkHealth().DroppedCount == 1 })
	sink.Close()

	l = NewLogger(st, nil)
	again := siem.sink("/")
	l.SetSink(again)
	defer again.Close()
	flushTimes(t, again, 2)
	events, err := l.Query(context.Background(), QueryFilter{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if h := l.SinkHealth(); h.DroppedCount != 1 || len(events) != 4 {
		t.Errorf("the SIEM has %v of 3 events, but dropped_count=%d healthy=%v waiting=%d, and the audit log does not mention it",
			siem.has(), h.DroppedCount, h.Healthy, h.WaitingCount)
	}
}

// A backup is put back while the SIEM already has later events. The new events must still be sent.
func TestSIEMAfterARestoredBackup(t *testing.T) {
	siem := startSIEM(t)
	st, l := openLog(t)
	logEvents(t, l, "a", "b")
	sink := siem.sink("/")
	l.SetSink(sink)
	flushTimes(t, sink, 1)
	copied := filepath.Join(t.TempDir(), "backup.db")
	if err := st.BackupTo(context.Background(), copied); err != nil {
		t.Fatal(err)
	}
	logEvents(t, l, "c", "d", "e")
	flushTimes(t, sink, 1)
	sink.Close()

	restored, err := store.Open(copied)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	l = NewLogger(restored, nil)
	again := siem.sink("/")
	l.SetSink(again)
	defer again.Close()
	logEvents(t, l, "after.restore")
	flushTimes(t, again, 1)
	if got := siem.has(); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 3}) {
		t.Errorf("the SIEM has %v", got)
	}
}

// Close in the middle of a send, again and again, while others log, flush and ask for the health. No event may be missing.
func TestSIEMSinkIsStoppedDuringASend(t *testing.T) {
	var mu sync.Mutex
	has, requests := map[int64]int{}, 0
	siem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		for line := range bytes.Lines(body) {
			var ev struct{ Sequence int64 }
			if json.Unmarshal(line, &ev) == nil {
				has[ev.Sequence]++
			}
		}
		requests++
		n := requests
		mu.Unlock()
		if n%3 == 0 { // the answer is cut off
			if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
				_, _ = io.WriteString(c, "HTTP/1.1 2")
				_ = c.Close()
			}
		}
	}))
	defer siem.Close()
	st, _ := openLog(t)
	for round := range 12 {
		l := NewLogger(st, nil)
		sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, FlushInterval: time.Millisecond, MaxBatchSize: 4, ShutdownTimeout: time.Duration(round%4) * 5 * time.Millisecond})
		l.SetSink(sink)
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				for range 5 {
					_, _ = l.Record(context.Background(), Entry{Action: "a"})
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
					_ = sink.Flush(ctx)
					cancel()
					_ = l.SinkHealth()
				}
			})
		}
		wg.Go(sink.Close)
		wg.Go(func() { l.SetSink(sink) })
		wg.Wait()
	}
	l := NewLogger(st, nil)
	sink := NewHTTPSink(SinkConfig{Endpoint: siem.URL, FlushInterval: 5 * time.Millisecond})
	l.SetSink(sink)
	defer sink.Close()
	logEvents(t, l, "last")
	waitFor(t, "nothing waits", func() bool { h := l.SinkHealth(); return h.Healthy && h.DeliveredCount > 0 && h.WaitingCount == 0 })
	mu.Lock()
	defer mu.Unlock()
	for seq := int64(1); seq <= 12*15+1; seq++ {
		if has[seq] == 0 {
			t.Errorf("the SIEM does not have event %d", seq)
		}
	}
}
