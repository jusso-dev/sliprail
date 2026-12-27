package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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

func TestHTTPSinkBatchDeliveryDegradationAndRecovery(t *testing.T) {
	ctx := context.Background()

	var (
		failMode   atomic.Bool
		mu         sync.Mutex
		received   []string
		authHeader string
	)

	mockSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		authHeader = r.Header.Get("Authorization")
		received = append(received, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer mockSIEM.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "sink.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, nil)
	sink := NewHTTPSink(SinkConfig{
		Endpoint:      mockSIEM.URL,
		Format:        "jsonl",
		BearerToken:   "siem-secret-token",
		Required:      true,
		FlushInterval: 5 * time.Second,
		MaxBatchSize:  10,
		HTTPClient:    mockSIEM.Client(),
	})
	defer sink.Close()
	logger.SetSink(sink)

	// 1. Healthy delivery of 2 events.
	_, _ = logger.Record(ctx, Entry{Action: "auth.login", ActorEmail: "alice@acme.demo"})
	_, _ = logger.Record(ctx, Entry{Action: "session.started", ActorEmail: "alice@acme.demo", TargetName: "syd-01"})
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("flush sink: %v", err)
	}

	h := logger.SinkHealth()
	if !h.Configured || !h.Healthy || h.DeliveredCount != 2 || h.ConsecutiveFailures != 0 {
		t.Fatalf("expected healthy sink with 2 delivered events, got %+v", h)
	}

	mu.Lock()
	gotAuth := authHeader
	combined := strings.Join(received, "")
	mu.Unlock()
	if gotAuth != "Bearer siem-secret-token" {
		t.Fatalf("expected Bearer auth header on SIEM push, got %q", gotAuth)
	}
	ver, err := VerifyJSONL(bytes.NewBufferString(combined), nil)
	if err != nil || !ver.Valid || ver.TotalEvents != 2 {
		t.Fatalf("pushed JSONL failed offline hash-chain verification: %+v (err=%v)", ver, err)
	}

	// 2. Simulate SIEM outage (503) -> sink transitions to degraded!
	failMode.Store(true)
	_, _ = logger.Record(ctx, Entry{Action: "session.killed", ActorEmail: "bob@acme.demo", TargetName: "syd-01"})
	_ = sink.Flush(ctx)
	if !logger.IsSinkDegraded() {
		t.Fatalf("expected sink to report degraded after 503 outage")
	}

	// 3. SIEM recovers (202) -> next delivery restores healthy state!
	failMode.Store(false)
	_, _ = logger.Record(ctx, Entry{Action: "session.ended", ActorEmail: "alice@acme.demo", TargetName: "syd-01"})
	_ = sink.Flush(ctx)
	if logger.IsSinkDegraded() {
		t.Fatalf("expected sink to recover to healthy after successful delivery, got %+v", logger.SinkHealth())
	}
	mu.Lock()
	combined = strings.Join(received, "")
	mu.Unlock()
	if ver, err := VerifyJSONL(bytes.NewBufferString(combined), nil); err != nil || !ver.Valid || ver.TotalEvents != 4 {
		t.Fatalf("the SIEM must also have the event from the outage, got %+v (err=%v)", ver, err)
	}

	// 4. CEF sink format test.
	var cefPayload string
	cefSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		cefPayload = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer cefSIEM.Close()

	cefSink := NewHTTPSink(SinkConfig{
		Endpoint:   cefSIEM.URL,
		Format:     "cef",
		HTTPClient: cefSIEM.Client(),
	})
	logger.SetSink(cefSink)
	_, _ = logger.Record(ctx, Entry{Action: "access.break_glass_invoked", Severity: "critical", ActorEmail: "alice@acme.demo"})
	_ = cefSink.Flush(ctx)
	cefSink.Close()
	if !strings.Contains(cefPayload, "CEF:0|Sliprail|Sliprail|") || !strings.Contains(cefPayload, "access.break_glass_invoked") {
		t.Fatalf("expected CEF payload delivered to SIEM, got %q", cefPayload)
	}

	// 5. SIEM sink must refuse HTTP redirects so Bearer tokens never leak across hosts.
	var redirectHit atomic.Bool
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()
	redirSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trapSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSIEM.Close()

	redirSink := NewHTTPSink(SinkConfig{
		Endpoint:    redirSIEM.URL,
		BearerToken: "siem-secret-token",
		HTTPClient:  redirSIEM.Client(),
	})
	logger.SetSink(redirSink)
	_, _ = logger.Record(ctx, Entry{Action: "audit.redirect_probe", ActorEmail: "alice@acme.demo"})
	_ = redirSink.Flush(ctx)
	hRedir := redirSink.Health()
	redirSink.Close()
	if redirectHit.Load() {
		t.Fatalf("SIEM HTTP sink followed redirect and leaked bearer token!")
	}
	if hRedir.Healthy || !strings.Contains(hRedir.LastError, "redirect") {
		t.Fatalf("expected degraded sink with redirect refusal error, got %+v", hRedir)
	}
}

func TestHTTPSinkRespectsMaxBatchSizeOnDrainAndRetryAfter429AndCheckpointEdges(t *testing.T) {
	ctx := context.Background()

	var (
		mu         sync.Mutex
		batchSizes []int
		firstCall  atomic.Bool
	)
	firstCall.Store(true)

	mockSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if firstCall.Swap(false) {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		lines := 0
		for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(ln) != "" {
				lines++
			}
		}
		mu.Lock()
		batchSizes = append(batchSizes, lines)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer mockSIEM.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "sink-batch.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, nil)
	sink := NewHTTPSink(SinkConfig{
		Endpoint:      mockSIEM.URL,
		Format:        "jsonl",
		FlushInterval: 10 * time.Second,
		MaxBatchSize:  3,
		HTTPClient:    mockSIEM.Client(),
	})
	logger.SetSink(sink)

	for i := 0; i < 7; i++ {
		if _, err := logger.Record(ctx, Entry{Action: "session.started", ActorEmail: "alice@acme.au"}); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if err := sink.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	sink.Close()

	mu.Lock()
	sizes := append([]int(nil), batchSizes...)
	mu.Unlock()
	total := 0
	for _, n := range sizes {
		if n > 3 {
			t.Fatalf("SIEM sink exceeded MaxBatchSize=3 during drain: got batch of %d (all=%v)", n, sizes)
		}
		total += n
	}
	if total != 7 {
		t.Fatalf("expected all 7 events delivered across chunked batches after 429 retry, got %d (%v)", total, sizes)
	}

	// Verify checkpoint rejects forged total_events != last_seq and timestamp mismatch even if receipt digest is re-signed.
	cp, err := logger.GenerateCheckpoint(ctx, "Acme IT AU", "Australia (Sydney)")
	if err != nil {
		t.Fatalf("generate checkpoint: %v", err)
	}
	badCount := cp
	badCount.TotalEvents = 99
	badCount.CheckpointSHA256, _ = computeCheckpointSHA256(badCount)
	verCount, err := logger.VerifyCheckpointAgainstDB(ctx, badCount)
	if err != nil || verCount.Valid || !strings.Contains(verCount.Error, "inconsistent checkpoint metadata") {
		t.Fatalf("expected inconsistent total_events checkpoint rejected, got %+v err=%v", verCount, err)
	}

	badTS := cp
	badTS.LastEventTimestamp = "2020-01-01T00:00:00Z"
	badTS.CheckpointSHA256, _ = computeCheckpointSHA256(badTS)
	verTS, err := logger.VerifyCheckpointAgainstDB(ctx, badTS)
	if err != nil || verTS.Valid || !strings.Contains(verTS.Error, "timestamp mismatch") {
		t.Fatalf("expected checkpoint timestamp mismatch rejected, got %+v err=%v", verTS, err)
	}

	// Verify checkpoint rejects forged first_seq != 1 on non-empty ledger and first_seq != 0 on empty checkpoint.
	badFirstSeq := cp
	badFirstSeq.FirstSeq = 3
	badFirstSeq.CheckpointSHA256, _ = computeCheckpointSHA256(badFirstSeq)
	verFirstSeq, err := logger.VerifyCheckpointAgainstDB(ctx, badFirstSeq)
	if err != nil || verFirstSeq.Valid || !strings.Contains(verFirstSeq.Error, "first_seq=1") {
		t.Fatalf("expected forged first_seq checkpoint rejected, got %+v err=%v", verFirstSeq, err)
	}

	badEmptyFirstSeq := Checkpoint{
		SchemaVersion: 1,
		FirstSeq:      1,
		LastSeq:       0,
		TotalEvents:   0,
		HeadHash:      GenesisPrevHash,
	}
	badEmptyFirstSeq.CheckpointSHA256, _ = computeCheckpointSHA256(badEmptyFirstSeq)
	verEmpty := VerifyCheckpointAgainstEvents(badEmptyFirstSeq, nil, nil)
	if verEmpty.Valid || !strings.Contains(verEmpty.Error, "inconsistent empty checkpoint") {
		t.Fatalf("expected empty checkpoint with first_seq=1 rejected, got %+v", verEmpty)
	}
}

func TestHTTPSinkBoundedShutdownDrainAndHeaderSanitisation(t *testing.T) {
	ctx := context.Background()

	// 1. Hanging SIEM server must not block Close() beyond ShutdownTimeout.
	blockCh := make(chan struct{})
	hangingSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-blockCh:
		}
	}))
	// Register hangingSIEM.Close() before close(blockCh) so LIFO defers unblock active handlers first.
	defer hangingSIEM.Close()
	defer close(blockCh)

	st, err := store.Open(filepath.Join(t.TempDir(), "sink-shutdown.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, nil)
	sink := NewHTTPSink(SinkConfig{
		Endpoint:        hangingSIEM.URL,
		Format:          "jsonl",
		FlushInterval:   5 * time.Second,
		MaxBatchSize:    2,
		ShutdownTimeout: 250 * time.Millisecond,
		HTTPClient:      hangingSIEM.Client(),
	})
	logger.SetSink(sink)

	for i := 0; i < 6; i++ {
		if _, err := logger.Record(ctx, Entry{Action: "session.started", ActorEmail: "alice@acme.au"}); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}

	start := time.Now()
	sink.Close()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("expected Close() to honour 250ms ShutdownTimeout against hanging SIEM, took %v", elapsed)
	}
	if !sink.IsDegraded() {
		t.Fatalf("expected sink to be marked degraded after shutdown timeout, got %+v", sink.Health())
	}

	// 2. BearerToken with embedded CR/LF must be stripped so header injection / request build failure cannot occur.
	var gotAuth string
	var gotInjected string
	headerSIEM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotInjected = r.Header.Get("X-Injected")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer headerSIEM.Close()

	sanitisedSink := NewHTTPSink(SinkConfig{
		Endpoint:    headerSIEM.URL,
		BearerToken: "  secret-token\r\nX-Injected: evil  ",
		HTTPClient:  headerSIEM.Client(),
	})
	logger.SetSink(sanitisedSink)
	if err := sanitisedSink.Flush(ctx); err != nil {
		t.Fatalf("flush sanitised sink: %v", err)
	}
	sanitisedSink.Close()
	if gotInjected != "" {
		t.Fatalf("expected no injected header from CRLF in bearer token, got %q", gotInjected)
	}
	if strings.ContainsAny(gotAuth, "\r\n") || !strings.HasPrefix(gotAuth, "Bearer secret-token") {
		t.Fatalf("expected sanitised Authorization header without CR/LF, got %q", gotAuth)
	}

	// 3. parseSinkRetryAfter handles HTTP-date values and caps upper bound cleanly.
	if d := parseSinkRetryAfter(time.Now().UTC().Add(2 * time.Second).Format(http.TimeFormat)); d <= 0 || d > 5*time.Second {
		t.Fatalf("expected HTTP-date Retry-After within (0, 5s], got %v", d)
	}
	if d := parseSinkRetryAfter(time.Now().UTC().Add(10 * time.Minute).Format(http.TimeFormat)); d != 5*time.Second {
		t.Fatalf("expected distant HTTP-date Retry-After capped at 5s, got %v", d)
	}
	if stripped := stripSinkHeaderControls("tok\x00\x1b\r\n"); stripped != "tok" {
		t.Fatalf("expected all ASCII control chars stripped from sink bearer token, got %q", stripped)
	}

	// 4. HTTP 503 Service Unavailable with Retry-After recovers cleanly on retry.
	var hits503 atomic.Int32
	siem503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits503.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer siem503.Close()
	sink503 := NewHTTPSink(SinkConfig{
		Endpoint:      siem503.URL,
		Format:        "jsonl",
		FlushInterval: 10 * time.Second,
		HTTPClient:    siem503.Client(),
	})
	logger.SetSink(sink503)
	if err := sink503.Flush(ctx); err != nil {
		t.Fatalf("flush 503 retry sink: %v", err)
	}
	sink503.Close()
	if h := sink503.Health(); !h.Healthy || h.DeliveredCount != 6 || hits503.Load() != 2 {
		t.Fatalf("expected HTTP 503 Retry-After recovery in 2 attempts, got health=%+v hits=%d", h, hits503.Load())
	}

	// 5. Transport error to an unreachable SIEM endpoint containing a SAS query token must redact secret path/query!
	secretSIEM := "https://127.0.0.1:1/dataCollectionRules/dcr-1/streams/SliprailAudit_CL?api-version=2023-01-01&sig=SIEM_SECRET_SAS_TOKEN"
	sinkSecret := NewHTTPSink(SinkConfig{
		Endpoint:      secretSIEM,
		Format:        "jsonl",
		FlushInterval: 10 * time.Second,
		HTTPClient:    &http.Client{Timeout: 500 * time.Millisecond},
	})
	logger.SetSink(sinkSecret)
	if err := sinkSecret.Flush(ctx); err != nil {
		t.Fatalf("flush secret SIEM sink: %v", err)
	}
	sinkSecret.Close()
	hSecret := sinkSecret.Health()
	if hSecret.Healthy || hSecret.LastError == "" {
		t.Fatalf("expected degraded sink after unreachable endpoint, got %+v", hSecret)
	}
	if strings.Contains(hSecret.LastError, "SIEM_SECRET_SAS_TOKEN") || strings.Contains(hSecret.LastError, "dcr-1") {
		t.Fatalf("SIEM sink Health().LastError leaked secret endpoint path/query: %q", hSecret.LastError)
	}
	if !strings.Contains(hSecret.LastError, "https://127.0.0.1:1/<redacted>") {
		t.Fatalf("SIEM sink Health().LastError missing redacted origin context: %q", hSecret.LastError)
	}
}

// siem is a SIEM that can be unreachable, and that can refuse some events.
type siem struct {
	*httptest.Server
	down       atomic.Bool
	refusesAll atomic.Bool
	refuses    string

	mu     sync.Mutex
	events []int64
}

func startSIEM(t *testing.T) *siem {
	t.Helper()
	s := &siem{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if s.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if s.refusesAll.Load() || s.refuses != "" && bytes.Contains(body, []byte(s.refuses)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for line := range bytes.Lines(body) {
			var ev struct{ Sequence int64 }
			if err := json.Unmarshal(line, &ev); err != nil {
				t.Errorf("%q: %v", line, err)
			}
			s.events = append(s.events, ev.Sequence)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *siem) has() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

func (s *siem) sink(path string) *HTTPSink {
	return NewHTTPSink(SinkConfig{Endpoint: s.URL + path, FlushInterval: 10 * time.Millisecond, HTTPClient: s.Client()})
}

func openLog(t *testing.T) (*store.Store, *Logger) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, NewLogger(st, nil)
}

func logEvents(t *testing.T, l *Logger, actions ...string) {
	t.Helper()
	for _, action := range actions {
		if _, err := l.Record(context.Background(), Entry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

// The SIEM cannot be reached, and then the server is restarted. No event may be missing afterwards, and none comes twice.
func TestSIEMGetsWhatHappenedWhileItWasDown(t *testing.T) {
	siem := startSIEM(t)
	st, l := openLog(t)
	logEvents(t, l, "before.siem") // the SIEM is set up later
	sink := siem.sink("/ingest?sig=1")
	l.SetSink(sink)
	waitFor(t, "the first event", func() bool { return len(siem.has()) == 1 })

	siem.down.Store(true)
	logEvents(t, l, "a", "b", "c")
	waitFor(t, "the sink reports the outage", func() bool { h := l.SinkHealth(); return !h.Healthy && h.WaitingCount == 3 })
	sink.Close()

	logEvents(t, NewLogger(st, nil), "user.admin_recovered") // by a command, while the server is not running
	siem.down.Store(false)
	l = NewLogger(st, nil)
	again := siem.sink("/ingest?sig=2") // a new token is no new SIEM
	l.SetSink(again)
	defer again.Close()
	logEvents(t, NewLogger(st, nil), "backup.created") // and one while it is
	waitFor(t, "all events", func() bool { return len(siem.has()) == 6 })
	if got := siem.has(); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 6}) {
		t.Errorf("the SIEM has %v", got)
	}
	waitFor(t, "nothing is waiting", func() bool { h := l.SinkHealth(); return h.Healthy && h.WaitingCount == 0 && h.LastError == "" })

	another := siem.sink("/another")
	l.SetSink(another)
	defer another.Close()
	waitFor(t, "another SIEM gets the whole log", func() bool { return len(siem.has()) == 12 })
}

// One event that the SIEM cannot read must not hold up the rest. If it refuses all of them, none is left out.
func TestSIEMThatRefusesEvents(t *testing.T) {
	siem := startSIEM(t)
	siem.refuses = "odd.event"
	_, l := openLog(t)
	logEvents(t, l, "a", "odd.event", "b")
	sink := siem.sink("/")
	l.SetSink(sink)
	defer sink.Close()
	waitFor(t, "the others", func() bool { h := l.SinkHealth(); return h.Healthy && h.DeliveredCount >= 2 && h.DroppedCount == 1 })
	waitFor(t, "the event that says so", func() bool { return len(siem.has()) == 3 }) // 4
	// Nothing comes after this one. Nobody could start a session until something else happens, if that held up the SIEM.
	logEvents(t, l, "odd.event")
	waitFor(t, "it goes on by itself", func() bool { h := l.SinkHealth(); return h.Healthy && h.DroppedCount == 2 && h.WaitingCount == 0 })
	if got := siem.has(); !slices.Equal(got, []int64{1, 3, 4, 6}) {
		t.Errorf("the SIEM has %v", got)
	}
	events, err := l.Query(context.Background(), QueryFilter{Action: "audit.siem_refused"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].DetailsJSON != `{"events":[2]}` || events[1].DetailsJSON != `{"events":[5]}` {
		t.Errorf("the log says %+v", events)
	}
}

// The SIEM refuses everything, as with a wrong setting there. Nothing is left out, and the log does not fill up.
func TestSIEMThatRefusesEverything(t *testing.T) {
	siem := startSIEM(t)
	siem.refusesAll.Store(true)
	_, l := openLog(t)
	logEvents(t, l, "a", "b")
	sink := siem.sink("/")
	l.SetSink(sink)
	defer sink.Close()
	for range 5 {
		if err := sink.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if h := l.SinkHealth(); h.Healthy || h.DroppedCount != 0 || h.WaitingCount != 3 {
		t.Errorf("%+v", h)
	}
	siem.refusesAll.Store(false)
	waitFor(t, "all events", func() bool { h := l.SinkHealth(); return h.Healthy && h.WaitingCount == 0 })
	if got := siem.has(); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Errorf("the SIEM has %v", got)
	}
}
