package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

// SessionsPaused is what people read if the audit log has to reach the SIEM and does not.
const SessionsPaused = "Nobody can start a session now, because the audit log does not reach the SIEM. Ask an administrator."

// SinkConfig says where the audit log is sent to, such as Microsoft Sentinel or Wedgetail.
type SinkConfig struct {
	Endpoint        string
	Format          string // "jsonl" (default) or "cef"
	BearerToken     string
	Required        bool
	FlushInterval   time.Duration
	MaxBatchSize    int
	ShutdownTimeout time.Duration
	HTTPClient      *http.Client
}

// SinkHealth says how sending to the SIEM goes, for /healthz/audit and the compliance report.
type SinkHealth struct {
	Configured          bool   `json:"configured"`
	Healthy             bool   `json:"healthy"`
	Required            bool   `json:"required"`
	Format              string `json:"format,omitempty"`
	DeliveredCount      int64  `json:"delivered_count"` // since the server started
	WaitingCount        int64  `json:"waiting_count"`   // events that the SIEM does not have yet
	FailedCount         int64  `json:"failed_count"`    // attempts that failed
	DroppedCount        int64  `json:"dropped_count"`   // events that this SIEM has ever refused, although it took later ones
	ConsecutiveFailures int    `json:"consecutive_failures"`
	LastSuccessAt       string `json:"last_success_at,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	LastErrorAt         string `json:"last_error_at,omitempty"`
}

// HTTPSink sends the audit log to a SIEM. It reads the events from the database and keeps there how far the SIEM has got.
// So the SIEM also gets what happened while it could not be reached, before the server was restarted, or in a command such
// as recover-admin. It can get an event twice, if its answer was lost.
type HTTPSink struct {
	cfg    SinkConfig
	client *http.Client

	flushCh     chan chan struct{}
	stopCh      chan struct{}
	doneCh      chan struct{}
	drainCtx    context.Context
	cancelDrain context.CancelFunc
	start       sync.Once
	once        sync.Once

	// Only run uses these.
	log          *Logger
	db           *sql.DB
	position     sinkPosition // how far the SIEM has got
	known        bool         // position has been read from the database
	saved        bool         // and it is the same there
	batch        int          // how many events go into one request at most, for now
	reported     *Event       // the last event about events that the SIEM refused, while it is not clear whether it takes any
	reportedFrom int64        // the first of those
	reportedTo   int64        // the last event that any report mentions
	retryAt      time.Time

	mu                  sync.RWMutex
	tried               bool // the SIEM has taken something, or nothing was waiting
	delivered           int64
	waiting             int64
	failed              int64
	dropped             int64
	consecutiveFailures int
	lastSuccessAt       string
	lastError           string
	lastErrorAt         string
}

// maxSinkPause is how long the sink waits at most before it tries a SIEM again that did not take the last events.
const maxSinkPause = 30 * time.Second

// NewHTTPSink prepares sending to a SIEM. Logger.SetSink starts it.
func NewHTTPSink(cfg SinkConfig) *HTTPSink {
	if strings.TrimSpace(cfg.Format) == "" {
		cfg.Format = "jsonl"
	}
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	cfg.BearerToken = stripSinkHeaderControls(strings.TrimSpace(cfg.BearerToken))
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 2 * time.Second
	}
	if cfg.MaxBatchSize <= 0 {
		cfg.MaxBatchSize = 50
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 8 * time.Second
	}
	client := &http.Client{}
	if cfg.HTTPClient != nil {
		*client = *cfg.HTTPClient
	}
	client.Timeout = cmp.Or(client.Timeout, 8*time.Second)
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	drainCtx, cancelDrain := context.WithCancel(context.Background())
	s := &HTTPSink{
		cfg:         cfg,
		client:      client,
		batch:       cfg.MaxBatchSize,
		flushCh:     make(chan chan struct{}, 8),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		drainCtx:    drainCtx,
		cancelDrain: cancelDrain,
	}
	return s
}

// attach starts sending an audit log.
func (s *HTTPSink) attach(l *Logger) {
	if s == nil {
		return
	}
	s.start.Do(func() {
		s.log, s.db = l, l.db
		go s.run()
	})
}

// Flush sends what is waiting now, and returns when that has worked or failed.
func (s *HTTPSink) Flush(ctx context.Context) error {
	if s == nil {
		return nil
	}
	ack := make(chan struct{})
	select {
	case s.flushCh <- ack:
	case <-s.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-s.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close sends what is waiting, for ShutdownTimeout at most. The rest is sent when the server starts again.
func (s *HTTPSink) Close() {
	if s == nil {
		return
	}
	s.start.Do(func() { close(s.doneCh) }) // it never ran
	s.once.Do(func() {
		close(s.stopCh)
		timer := time.AfterFunc(s.cfg.ShutdownTimeout, s.cancelDrain)
		<-s.doneCh
		timer.Stop()
		s.cancelDrain()
	})
}

// Health returns a snapshot of SIEM sink delivery health.
func (s *HTTPSink) Health() SinkHealth {
	if s == nil {
		return SinkHealth{Configured: false, Healthy: true}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	lastError := s.lastError
	if !s.tried && lastError == "" {
		lastError = "Sliprail has just started, and the SIEM has not taken anything yet"
	}
	return SinkHealth{
		Configured:          true,
		Healthy:             s.tried && s.consecutiveFailures == 0,
		Required:            s.cfg.Required,
		Format:              s.cfg.Format,
		DeliveredCount:      s.delivered,
		WaitingCount:        s.waiting,
		FailedCount:         s.failed,
		DroppedCount:        s.dropped,
		ConsecutiveFailures: s.consecutiveFailures,
		LastSuccessAt:       s.lastSuccessAt,
		LastError:           lastError,
		LastErrorAt:         s.lastErrorAt,
	}
}

// IsDegraded returns true when the configured sink is failing delivery.
func (s *HTTPSink) IsDegraded() bool {
	if s == nil {
		return false
	}
	return !s.Health().Healthy
}

func (s *HTTPSink) run() {
	defer close(s.doneCh)
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()
	s.forward() // at once, because nobody can start a session before that if the SIEM is required
	for {
		select {
		case <-ticker.C:
			if time.Now().After(s.retryAt) {
				s.forward()
			}
		case ack := <-s.flushCh:
			s.forward()
			close(ack)
		case <-s.stopCh:
			s.forward()
			return
		}
	}
}

// forward sends all events that the SIEM does not have yet, in order.
func (s *HTTPSink) forward() {
	if err := s.sendWaiting(s.drainCtx); err != nil {
		s.recordFailure(err)
		s.mu.RLock()
		failures := s.consecutiveFailures
		s.mu.RUnlock()
		s.retryAt = time.Now().Add(min(s.cfg.FlushInterval<<min(failures, 8), maxSinkPause))
	}
}

func (s *HTTPSink) sendWaiting(ctx context.Context) error {
	if err := s.checkPosition(ctx); err != nil {
		return err
	}
	for {
		var last int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM audit_events`).Scan(&last); err != nil {
			return fmt.Errorf("read the audit log: %w", err)
		}
		s.mu.Lock()
		s.waiting = max(0, last-s.position.Seq)
		s.mu.Unlock()
		if last <= s.position.Seq {
			if !s.saved {
				if err := s.savePosition(ctx); err != nil {
					return err
				}
			}
			s.succeeded(0)
			return nil
		}
		events, err := s.next(ctx)
		if err != nil || len(events) == 0 {
			return err
		}
		start := time.Now()
		if err := s.sendBatch(ctx, events); err != nil {
			if noAnswer(err) {
				s.batch = max(1, s.batch/2) // it can be too much for one request
			}
			return err
		}
		if time.Since(start) < s.client.Timeout/4 {
			s.batch = min(2*s.batch, s.cfg.MaxBatchSize)
		}
	}
}

// noAnswer reports whether a request failed without an answer from the SIEM.
func noAnswer(err error) bool {
	var failed *url.Error
	return errors.As(err, &failed)
}

// next reads the events after the last one that the SIEM has.
func (s *HTTPSink) next(ctx context.Context) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, event_id, timestamp, action, outcome, severity,
		actor_id, actor_email, actor_role,
		target_id, target_name, session_id, grant_id,
		client_ip, reason, ticket_ref, details_json,
		prev_hash, event_hash, hmac_sig
		FROM audit_events WHERE seq > ? ORDER BY seq LIMIT ?`, s.position.Seq, s.batch)
	if err != nil {
		return nil, fmt.Errorf("read the audit log: %w", err)
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

// errSinkRefused means that the SIEM does not take these events, although it can be reached.
var errSinkRefused = errors.New("it does not take an event")

// sendBatch sends some events. If the SIEM refuses them, it sends each on its own, so that an event that the SIEM cannot
// read does not hold up the rest. An event is left out only if the SIEM takes another one after it. Otherwise something
// else is wrong, and it is sent again.
func (s *HTTPSink) sendBatch(ctx context.Context, events []Event) error {
	err := s.deliver(ctx, events)
	if err == nil {
		return s.accepted(ctx, events[len(events)-1], len(events), 0)
	}
	if !errors.Is(err, errSinkRefused) {
		return err
	}
	var refused, leftOut []int64
	var news []int64 // of the refused events, those that no report mentions yet. There is no report about a report
	defer func() {
		if len(leftOut) > 0 {
			_, _ = s.report(ctx, leftOut) // Record says so if it cannot log this
		}
	}()
	for _, ev := range events {
		if len(events) > 1 {
			err = s.deliver(ctx, []Event{ev})
		}
		switch {
		case err == nil:
			leftOut = append(leftOut, news...)
			if err := s.accepted(ctx, ev, 1, len(refused)); err != nil {
				return err
			}
			refused, news = nil, nil
		case errors.Is(err, errSinkRefused):
			refused = append(refused, ev.Seq)
			if ev.Action != "audit.siem_refused" && ev.Seq > s.reportedTo {
				news = append(news, ev.Seq)
			}
		default:
			return err
		}
	}
	if len(refused) == 0 {
		return nil
	}
	// Is it only these, or does the SIEM take nothing at all? The event that says so tells, and nobody has to cause another.
	if len(news) > 0 && (s.reported == nil || s.reportedFrom != refused[0]) {
		report, err := s.report(ctx, news)
		if err != nil {
			return err
		}
		s.reported, s.reportedFrom, news = &report, refused[0], nil
	}
	if s.reported == nil {
		return err
	}
	if err := s.deliver(ctx, []Event{*s.reported}); err != nil {
		return err
	}
	leftOut = append(leftOut, news...)
	last := events[len(events)-1]
	if s.reported.Seq == last.Seq+1 {
		return s.accepted(ctx, *s.reported, 1, len(refused))
	}
	return s.accepted(ctx, last, 0, len(refused)) // it is sent once more, in its place
}

// report logs that the SIEM refused some events.
func (s *HTTPSink) report(ctx context.Context, refused []int64) (Event, error) {
	s.reportedTo = refused[len(refused)-1]
	return s.log.Record(ctx, Entry{Action: "audit.siem_refused", Outcome: "failed", Severity: "high", ActorEmail: "system:siem",
		Reason:  "The SIEM refused some events. Check whether it has them now, because Sliprail may have sent them again.",
		Details: map[string]any{"events": refused}})
}

// accepted notes that the SIEM has all events up to this one, except for the ones that it refused.
func (s *HTTPSink) accepted(ctx context.Context, last Event, delivered, refused int) error {
	s.position = sinkPosition{Seq: last.Seq, Hash: last.EventHash, Refused: s.position.Refused + int64(refused)}
	s.saved = false
	s.succeeded(delivered)
	s.mu.Lock()
	s.dropped = s.position.Refused
	s.mu.Unlock()
	return s.savePosition(ctx)
}

// succeeded notes that nothing is wrong.
func (s *HTTPSink) succeeded(delivered int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tried, s.consecutiveFailures, s.lastError = true, 0, ""
	if delivered > 0 {
		s.delivered += int64(delivered)
		s.lastSuccessAt = store.FormatTime(store.NowUTC())
	}
}

// sinkPosition says how far a SIEM has got.
type sinkPosition struct {
	Seq     int64  `json:"seq"`     // the last event that it has
	Hash    string `json:"hash"`    // of that event
	Refused int64  `json:"refused"` // how many it did not take
}

// positionKey names the setting that says how far this SIEM has got. Another SIEM gets the whole audit log. The address
// itself can be a secret, and a token in its query can change.
func (s *HTTPSink) positionKey() string {
	endpoint := s.cfg.Endpoint
	if u, err := url.Parse(endpoint); err == nil {
		endpoint = u.Scheme + "://" + u.Host + u.Path
	}
	sum := sha256.Sum256([]byte(endpoint))
	return "siem_position:" + hex.EncodeToString(sum[:8])
}

// checkPosition reads how far the SIEM has got, and checks that the audit log still has that event. If someone has removed
// or replaced events, new ones could have numbers that the SIEM seems to have already. So it gets the whole log again.
func (s *HTTPSink) checkPosition(ctx context.Context) error {
	if !s.known {
		var saved string
		err := s.db.QueryRowContext(ctx, `SELECT value_json FROM system_settings WHERE key = ?`, s.positionKey()).Scan(&saved)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read how far the SIEM has got: %w", err)
		}
		var position sinkPosition
		if json.Unmarshal([]byte(saved), &position) != nil {
			position.Seq, _ = strconv.ParseInt(saved, 10, 64) // as it was saved at first
		}
		s.position, s.known, s.saved = position, true, true
		s.mu.Lock()
		s.dropped = position.Refused
		s.mu.Unlock()
	}
	if s.position.Seq == 0 {
		return nil
	}
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT event_hash FROM audit_events WHERE seq = ?`, s.position.Seq).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read the audit log: %w", err)
	}
	if err == nil && (hash == s.position.Hash || s.position.Hash == "") {
		return nil
	}
	if _, err := s.log.Record(ctx, Entry{Action: "audit.history_changed", Outcome: "failed", Severity: "critical", ActorEmail: "system:siem",
		Reason:  "The SIEM has an event that is no longer in the audit log. Someone may have removed or replaced events. The SIEM gets the whole log again, so compare the two.",
		Details: map[string]any{"event": s.position.Seq, "event_hash": s.position.Hash}}); err != nil {
		return err
	}
	s.position, s.saved = sinkPosition{Refused: s.position.Refused}, false
	return s.savePosition(ctx) // or the next start finds the same change again
}

func (s *HTTPSink) savePosition(ctx context.Context) error {
	value, err := json.Marshal(s.position)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO system_settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, 'system:siem')
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`, s.positionKey(), string(value), store.FormatTime(store.NowUTC())); err != nil {
		return fmt.Errorf("save how far the SIEM has got: %w", err)
	}
	s.saved = true
	return nil
}

// deliver sends events in one request, and tries again at once if the SIEM is only busy.
func (s *HTTPSink) deliver(ctx context.Context, events []Event) error {
	var body bytes.Buffer
	contentType, export := "application/x-ndjson; charset=utf-8", ExportJSONL
	if s.cfg.Format == "cef" {
		contentType, export = "text/plain; charset=utf-8", ExportCEF
	}
	if err := export(&body, events); err != nil {
		return err
	}
	var lastErr error
	pause := time.Duration(0)
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(cmp.Or(pause, time.Duration(attempt*100)*time.Millisecond)):
			}
		}
		var again bool
		if again, pause, lastErr = s.post(ctx, contentType, body.Bytes()); lastErr == nil || !again {
			return lastErr
		}
	}
	return lastErr
}

func (s *HTTPSink) post(ctx context.Context, contentType string, payload []byte) (again bool, pause time.Duration, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "Sliprail-Audit-Sink/1.0")
	if s.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.BearerToken)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var timeout interface{ Timeout() bool }
		return !errors.As(err, &timeout) || !timeout.Timeout(), 0, err // it would take as long again
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch status := resp.StatusCode; {
	case status >= 200 && status < 300:
		return false, 0, nil
	case status >= 300 && status < 400:
		return false, 0, fmt.Errorf("the SIEM answered with a redirect (HTTP %d), and Sliprail does not follow it, to keep the token safe", status)
	case status == http.StatusTooManyRequests, status >= 500:
		return true, parseSinkRetryAfter(resp.Header.Get("Retry-After")), fmt.Errorf("the SIEM answered with HTTP %d", status)
	case status == http.StatusBadRequest, status == http.StatusRequestEntityTooLarge, status == http.StatusUnprocessableEntity:
		return false, 0, fmt.Errorf("the SIEM answered with HTTP %d: %w", status, errSinkRefused)
	default:
		return false, 0, fmt.Errorf("the SIEM answered with HTTP %d", status)
	}
}

func stripSinkHeaderControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

func parseSinkRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	const maxRetryAfter = 5 * time.Second
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 10 * time.Millisecond
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 10 * time.Millisecond
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return 0
}

func (s *HTTPSink) recordFailure(err error) {
	s.mu.Lock()
	s.failed++
	s.consecutiveFailures++
	s.lastError = RedactError(err, s.cfg.Endpoint).Error()
	s.lastErrorAt = store.FormatTime(store.NowUTC())
	s.mu.Unlock()
}

// RedactError takes the parts of an address that can be secret out of the error of a request to a SIEM or webhook, because people
// see that error, and it can be in the audit log.
func RedactError(err error, endpoint string) error {
	if err == nil {
		return nil
	}
	redacted := redactSinkURLToOrigin(endpoint)
	var ue *url.Error
	if errors.As(err, &ue) {
		target := redactSinkURLToOrigin(ue.URL)
		if target == "" {
			target = redacted
		}
		cause := ""
		if ue.Err != nil {
			cause = redactSinkAddress(ue.Err.Error(), endpoint)
		}
		if cause != "" {
			return fmt.Errorf("%s %q: %s", ue.Op, target, cause)
		}
		return fmt.Errorf("%s %q: request failed", ue.Op, target)
	}
	return errors.New(redactSinkAddress(err.Error(), endpoint))
}

// redactSinkAddress takes out everything in a message that is part of the address and can be a secret. A gateway
// can repeat it in an answer that Go cannot read, and then it is in the error.
func redactSinkAddress(msg, endpoint string) string {
	if strings.Contains(msg, "Location header") {
		return "it answered with a redirect that Sliprail cannot read"
	}
	if endpoint != "" {
		msg = strings.ReplaceAll(msg, endpoint, redactSinkURLToOrigin(endpoint))
	}
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return msg
	}
	parts := []string{u.RequestURI(), u.EscapedPath(), u.Path, u.RawQuery}
	for _, values := range u.Query() {
		for _, value := range values {
			parts = append(parts, value, url.QueryEscape(value))
		}
	}
	if password, ok := u.User.Password(); ok {
		parts = append(parts, u.User.String(), password)
	}
	for _, part := range parts {
		if len(part) > 3 { // not "/"
			msg = strings.ReplaceAll(msg, part, "<redacted>")
		}
	}
	return msg
}

func redactSinkURLToOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-endpoint>"
	}
	return u.Scheme + "://" + u.Host + "/<redacted>"
}
