package audit

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/store"
)

// GenesisPrevHash is the fixed predecessor hash for sequence 1.
const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Event represents a single tamper-evident audit entry in the hash chain.
type Event struct {
	Seq         int64          `json:"seq"`
	EventID     string         `json:"event_id"`
	Timestamp   string         `json:"timestamp"`
	Action      string         `json:"action"`
	Outcome     string         `json:"outcome"`
	Severity    string         `json:"severity"`
	ActorID     string         `json:"actor_id,omitempty"`
	ActorEmail  string         `json:"actor_email,omitempty"`
	ActorRole   string         `json:"actor_role,omitempty"`
	TargetID    string         `json:"target_id,omitempty"`
	TargetName  string         `json:"target_name,omitempty"`
	SessionID   string         `json:"session_id,omitempty"`
	GrantID     string         `json:"grant_id,omitempty"`
	ClientIP    string         `json:"client_ip,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	TicketRef   string         `json:"ticket_ref,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
	DetailsJSON string         `json:"-"`
	PrevHash    string         `json:"prev_hash"`
	EventHash   string         `json:"event_hash"`
	HMACSig     string         `json:"hmac_sig,omitempty"`
}

// Entry is the caller-provided payload for recording a new audit event.
type Entry struct {
	Action     string
	Outcome    string
	Severity   string
	ActorID    string
	ActorEmail string
	ActorRole  string
	TargetID   string
	TargetName string
	SessionID  string
	GrantID    string
	ClientIP   string
	Reason     string
	TicketRef  string
	Details    map[string]any
	Timestamp  time.Time
}

// QueryFilter controls audit log listing and export filtering.
type QueryFilter struct {
	Action    string
	Actor     string
	Outcome   string
	Severity  string
	Search    string
	SessionID string
	GrantID   string
	Since     time.Time
	Until     time.Time
	Limit     int
	Offset    int
}

// Outcomes and Severities are the values that an entry can have.
var (
	Outcomes   = []string{"success", "denied", "refused", "failed"}
	Severities = []string{"info", "low", "medium", "high", "critical"}
)

// VerificationResult reports the integrity check outcome for the audit hash chain.
type VerificationResult struct {
	Valid       bool   `json:"valid"`
	TotalEvents int64  `json:"total_events"`
	FirstSeq    int64  `json:"first_seq"`
	LastSeq     int64  `json:"last_seq"`
	HeadHash    string `json:"head_hash"`
	HMACChecked bool   `json:"hmac_checked"`
	// SignedFromSeq is the first signed event. Its signature also covers every earlier event,
	// because each event includes the hash of the one before it.
	SignedFromSeq int64  `json:"signed_from_seq,omitempty"`
	BrokenAtSeq   int64  `json:"broken_at_seq,omitempty"`
	Error         string `json:"error,omitempty"`
	VerifiedAt    string `json:"verified_at"`
}

// Logger appends, queries, exports, and verifies hash-chained audit events.
type Logger struct {
	db           *sql.DB
	read         *sql.DB // for long queries, see store.Reader
	hmacKey      []byte
	mu           sync.Mutex
	sink         *HTTPSink
	listeners    []func(Event)
	often        often
	verifyMu     sync.RWMutex
	lastVerify   *VerificationResult
	verified     *chainVerifier // furthest point in the ledger that this process has verified
	lastVerifyAt time.Time
}

// AddListener registers a non-blocking callback invoked after each audit event commits to SQLite.
func (l *Logger) AddListener(fn func(Event)) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.listeners = append(l.listeners, fn)
	l.mu.Unlock()
}

// SetSink starts sending the audit log to a SIEM.
func (l *Logger) SetSink(s *HTTPSink) {
	l.mu.Lock()
	l.sink = s
	l.mu.Unlock()
	s.attach(l)
}

// SinkHealth returns the live status of the configured SIEM audit sink.
func (l *Logger) SinkHealth() SinkHealth {
	l.mu.Lock()
	s := l.sink
	l.mu.Unlock()
	return s.Health()
}

// IsSinkDegraded reports whether a configured SIEM sink is currently failing delivery.
func (l *Logger) IsSinkDegraded() bool {
	l.mu.Lock()
	s := l.sink
	l.mu.Unlock()
	return s.IsDegraded()
}

// NewLogger creates an audit logger backed by the given SQLite store.
func NewLogger(s *store.Store, hmacKey []byte) *Logger {
	var keyCopy []byte
	if len(hmacKey) > 0 {
		keyCopy = append([]byte(nil), hmacKey...)
	}
	return &Logger{
		db:      s.DB(),
		read:    s.Reader(),
		hmacKey: keyCopy,
	}
}

// canonicalPayload is serialised deterministically before SHA-256 hashing.
// Field order is fixed and must never change across versions.
type canonicalPayload struct {
	Seq         int64  `json:"seq"`
	EventID     string `json:"event_id"`
	Timestamp   string `json:"timestamp"`
	Action      string `json:"action"`
	Outcome     string `json:"outcome"`
	Severity    string `json:"severity"`
	ActorID     string `json:"actor_id"`
	ActorEmail  string `json:"actor_email"`
	ActorRole   string `json:"actor_role"`
	TargetID    string `json:"target_id"`
	TargetName  string `json:"target_name"`
	SessionID   string `json:"session_id"`
	GrantID     string `json:"grant_id"`
	ClientIP    string `json:"client_ip"`
	Reason      string `json:"reason"`
	TicketRef   string `json:"ticket_ref"`
	DetailsJSON string `json:"details_json"`
	PrevHash    string `json:"prev_hash"`
}

// ComputeHash calculates the deterministic SHA-256 hash of an audit event.
func ComputeHash(e Event) (string, error) {
	detailsJSON := e.DetailsJSON
	if detailsJSON == "" {
		b, err := canonicaliseDetails(e.Details)
		if err != nil {
			return "", err
		}
		detailsJSON = b
	}
	payload := canonicalPayload{
		Seq:         e.Seq,
		EventID:     e.EventID,
		Timestamp:   e.Timestamp,
		Action:      e.Action,
		Outcome:     e.Outcome,
		Severity:    e.Severity,
		ActorID:     e.ActorID,
		ActorEmail:  e.ActorEmail,
		ActorRole:   e.ActorRole,
		TargetID:    e.TargetID,
		TargetName:  e.TargetName,
		SessionID:   e.SessionID,
		GrantID:     e.GrantID,
		ClientIP:    e.ClientIP,
		Reason:      e.Reason,
		TicketRef:   e.TicketRef,
		DetailsJSON: detailsJSON,
		PrevHash:    e.PrevHash,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal canonical audit payload: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// ComputeHMAC calculates an optional HMAC-SHA256 over the event hash.
func ComputeHMAC(eventHash string, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(eventHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func canonicaliseDetails(details map[string]any) (string, error) {
	if len(details) == 0 {
		return "{}", nil
	}
	// encoding/json sorts map keys lexicographically, guaranteeing determinism.
	b, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("marshal audit details: %w", err)
	}
	return string(b), nil
}

// Record appends a new tamper-evident event to the hash chain.
func (l *Logger) Record(ctx context.Context, entry Entry) (Event, error) {
	events, err := l.RecordWith(ctx, func(*sql.Tx) ([]Entry, error) { return []Entry{entry}, nil })
	if err != nil {
		// Many callers can do nothing about it, because what they log has already happened.
		log.Printf("audit: %s by %s could not be logged: %v", entry.Action, entry.ActorEmail, err)
		return Event{}, err
	}
	return events[0], nil
}

// Change makes a change to the database and logs it, or does neither. Without a logger it only makes the change.
func Change(ctx context.Context, db *sql.DB, l *Logger, fn func(tx *sql.Tx) ([]Entry, error)) error {
	if l != nil {
		_, err := l.RecordWith(ctx, fn)
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordWith makes a change to the database and logs it, or does neither. The change must use only the transaction,
// because the database has no other connection.
func (l *Logger) RecordWith(ctx context.Context, change func(tx *sql.Tx) ([]Entry, error)) ([]Event, error) {
	// What happened must be logged even if the person who asked for it has closed their browser.
	events, listeners, err := l.changeAndCommit(context.WithoutCancel(ctx), change)
	if err != nil {
		return nil, err
	}
	// Without l.mu, because a listener can ask for SinkHealth, or log something itself.
	for _, ev := range events {
		for _, fn := range listeners {
			fn(ev)
		}
	}
	return events, nil
}

func (l *Logger) changeAndCommit(ctx context.Context, change func(tx *sql.Tx) ([]Entry, error)) ([]Event, []func(Event), error) {
	l.mu.Lock() // before the transaction, or two callers can wait for each other
	defer l.mu.Unlock()

	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin audit transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	entries, err := change(tx)
	if err != nil {
		return nil, nil, err
	}
	events := make([]Event, 0, len(entries))
	for _, entry := range entries {
		ev, err := l.append(ctx, tx, entry)
		if err != nil {
			return nil, nil, err
		}
		events = append(events, ev)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit audit event: %w", err)
	}
	return events, slices.Clone(l.listeners), nil
}

// shorten cuts something off that is longer than any email address. A SIEM can refuse very long events.
func shorten(s string) string {
	const longest = 320
	if len(s) <= longest {
		return s
	}
	return strings.ToValidUTF8(s[:longest], "") + "..."
}

// append adds an event to the end of the chain.
func (l *Logger) append(ctx context.Context, tx *sql.Tx, entry Entry) (Event, error) {
	if strings.TrimSpace(entry.Action) == "" {
		return Event{}, errors.New("audit action is required")
	}
	outcome := entry.Outcome
	if outcome == "" {
		outcome = "success"
	}
	severity := entry.Severity
	if severity == "" {
		severity = defaultSeverity(entry.Action, outcome)
	}
	ts := entry.Timestamp
	if ts.IsZero() {
		ts = store.NowUTC()
	}
	detailsJSON, err := canonicaliseDetails(entry.Details)
	if err != nil {
		return Event{}, err
	}

	var lastSeq int64
	var prevHash string
	err = tx.QueryRowContext(ctx,
		`SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`,
	).Scan(&lastSeq, &prevHash)
	if errors.Is(err, sql.ErrNoRows) {
		lastSeq = 0
		prevHash = GenesisPrevHash
	} else if err != nil {
		return Event{}, fmt.Errorf("read chain head: %w", err)
	}

	ev := Event{
		Seq:         lastSeq + 1,
		EventID:     uuid.NewString(),
		Timestamp:   store.FormatTime(ts),
		Action:      entry.Action,
		Outcome:     outcome,
		Severity:    severity,
		ActorID:     entry.ActorID,
		ActorEmail:  shorten(entry.ActorEmail), // of a failed sign-in, so it can be anything
		ActorRole:   entry.ActorRole,
		TargetID:    entry.TargetID,
		TargetName:  entry.TargetName,
		SessionID:   entry.SessionID,
		GrantID:     entry.GrantID,
		ClientIP:    shorten(entry.ClientIP),
		Reason:      entry.Reason,
		TicketRef:   entry.TicketRef,
		Details:     entry.Details,
		DetailsJSON: detailsJSON,
		PrevHash:    prevHash,
	}

	eventHash, err := ComputeHash(ev)
	if err != nil {
		return Event{}, err
	}
	ev.EventHash = eventHash
	ev.HMACSig = ComputeHMAC(eventHash, l.hmacKey)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_events (
			seq, event_id, timestamp, action, outcome, severity,
			actor_id, actor_email, actor_role,
			target_id, target_name, session_id, grant_id,
			client_ip, reason, ticket_ref, details_json,
			prev_hash, event_hash, hmac_sig
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Seq, ev.EventID, ev.Timestamp, ev.Action, ev.Outcome, ev.Severity,
		ev.ActorID, ev.ActorEmail, ev.ActorRole,
		ev.TargetID, ev.TargetName, ev.SessionID, ev.GrantID,
		ev.ClientIP, ev.Reason, ev.TicketRef, ev.DetailsJSON,
		ev.PrevHash, ev.EventHash, ev.HMACSig,
	)
	if err != nil {
		return Event{}, fmt.Errorf("insert audit event: %w", err)
	}
	return ev, nil
}

// Query returns audit events ordered newest-first (for UI) or oldest-first if ascending is true.
func (l *Logger) Query(ctx context.Context, filter QueryFilter, ascending bool) ([]Event, error) {
	events, _, err := l.queryInternal(ctx, filter, ascending, false)
	return events, err
}

// QueryPage returns up to filter.Limit (default 200, max 10000) matching audit events and reports
// via hasMore whether additional matching events exist beyond the returned slice.
func (l *Logger) QueryPage(ctx context.Context, filter QueryFilter, ascending bool) ([]Event, bool, error) {
	return l.queryInternal(ctx, filter, ascending, true)
}

func (l *Logger) queryInternal(ctx context.Context, filter QueryFilter, ascending, lookahead bool) ([]Event, bool, error) {
	var clauses []string
	var args []any

	if filter.Action != "" {
		clauses = append(clauses, `action LIKE ? ESCAPE '\'`)
		args = append(args, escapeLike(filter.Action)+"%")
	}
	if filter.Actor != "" {
		clauses = append(clauses, `actor_email LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(filter.Actor)+"%")
	}
	if filter.Outcome != "" {
		clauses = append(clauses, "outcome = ?")
		args = append(args, filter.Outcome)
	}
	if filter.Severity != "" {
		clauses = append(clauses, "severity = ?")
		args = append(args, filter.Severity)
	}
	if s := strings.TrimSpace(filter.Search); s != "" {
		pat := "%" + escapeLike(s) + "%"
		clauses = append(clauses, `(target_name LIKE ? ESCAPE '\' OR ticket_ref LIKE ? ESCAPE '\' OR reason LIKE ? ESCAPE '\' OR client_ip LIKE ? ESCAPE '\' OR details_json LIKE ? ESCAPE '\' OR actor_email LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat, pat, pat, pat, pat)
	}
	if filter.SessionID != "" {
		clauses = append(clauses, "session_id = ?")
		args = append(args, filter.SessionID)
	}
	if filter.GrantID != "" {
		clauses = append(clauses, "grant_id = ?")
		args = append(args, filter.GrantID)
	}
	if !filter.Since.IsZero() {
		clauses = append(clauses, "timestamp >= ?")
		args = append(args, store.FormatTime(filter.Since))
	}
	if !filter.Until.IsZero() {
		clauses = append(clauses, "timestamp <= ?")
		args = append(args, store.FormatTime(filter.Until))
	}

	query := `SELECT seq, event_id, timestamp, action, outcome, severity,
		actor_id, actor_email, actor_role,
		target_id, target_name, session_id, grant_id,
		client_ip, reason, ticket_ref, details_json,
		prev_hash, event_hash, hmac_sig
		FROM audit_events`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	if ascending {
		query += " ORDER BY seq ASC"
	} else {
		query += " ORDER BY seq DESC"
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 200
	} else if limit > 10000 {
		limit = 10000
	}
	sqlLimit := limit
	if lookahead {
		sqlLimit = limit + 1
	}
	query += " LIMIT ?"
	args = append(args, sqlLimit)
	if filter.Offset > 0 {
		query += " OFFSET ?"
		args = append(args, filter.Offset)
	}

	rows, err := l.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	events := make([]Event, 0)
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, false, err
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("iterate audit events: %w", err)
	}
	hasMore := false
	if lookahead && len(events) > limit {
		hasMore = true
		events = events[:limit]
	}
	return events, hasMore, nil
}

// LastVerification returns the most recently cached chain verification result and its UTC timestamp.
func (l *Logger) LastVerification() (VerificationResult, time.Time, bool) {
	l.verifyMu.RLock()
	defer l.verifyMu.RUnlock()
	if l.lastVerify == nil {
		return VerificationResult{}, time.Time{}, false
	}
	return *l.lastVerify, l.lastVerifyAt, true
}

// StartIntegrityMonitor runs an immediate audit hash-chain self-check and then repeats every interval
// until ctx is cancelled, invoking onFailure whenever the chain reports invalid.
func (l *Logger) StartIntegrityMonitor(ctx context.Context, interval time.Duration, onFailure func(VerificationResult)) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	checkOnce := func() {
		res, err := l.VerifyChain(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// A check that could not finish must be reported, not mistaken for a clean ledger.
			res = VerificationResult{Error: fmt.Sprintf("the check could not finish: %v", err)}
		}
		if !res.Valid && onFailure != nil {
			onFailure(res)
		}
	}
	checkOnce()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				checkOnce()
			}
		}
	}()
}

// ErrSigningKeyMismatch reports that new events would not match the way the ledger is signed.
var ErrSigningKeyMismatch = errors.New("SLIPRAIL_AUDIT_HMAC_KEY is missing or does not match this ledger; writing without the right key would make the ledger fail verification")

// CheckSigningKey confirms that this logger signs events the same way as the latest one in the ledger.
// Commands that write from outside the server call it before changing anything.
func (l *Logger) CheckSigningKey(ctx context.Context) error {
	var hash, sig string
	err := l.db.QueryRowContext(ctx, `SELECT event_hash, hmac_sig FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&hash, &sig)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the latest audit event: %w", err)
	}
	want := ""
	if len(l.hmacKey) > 0 {
		want = ComputeHMAC(hash, l.hmacKey)
	}
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return ErrSigningKeyMismatch
	}
	return nil
}

// PrepareSigning is called when the server starts. It refuses to continue without the key that a signed
// ledger needs. When signing has just been turned on, it writes the first signed event straight away,
// which protects everything recorded before it.
func (l *Logger) PrepareSigning(ctx context.Context) error {
	err := l.CheckSigningKey(ctx)
	if !errors.Is(err, ErrSigningKeyMismatch) || len(l.hmacKey) == 0 {
		return err
	}
	var signed bool
	if err := l.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE hmac_sig != '')`).Scan(&signed); err != nil {
		return fmt.Errorf("check for signed audit events: %w", err)
	}
	if signed {
		return ErrSigningKeyMismatch
	}
	_, err = l.Record(ctx, Entry{
		Action: "audit.signing_enabled", Outcome: "success", Severity: "high", ActorEmail: "system:server",
		Reason: "Audit signing turned on. Earlier events were not signed when they were written.",
	})
	return err
}

// pageSize is how many events are read at once, so that a long log takes neither much memory nor a connection for long.
const pageSize = 2000

// Status reports on the ledger cheaply enough to call from a dashboard or health check. It checks only
// events added since the last verification, and that nothing already verified has gone missing.
// Changes to older events are found by VerifyChain, which the integrity monitor runs regularly.
// VerifiedAt is the time of the last full check.
func (l *Logger) Status(ctx context.Context) (VerificationResult, error) {
	l.verifyMu.RLock()
	last, verified := l.lastVerify, l.verified
	l.verifyMu.RUnlock()
	if last == nil {
		return l.VerifyChain(ctx)
	}
	if !last.Valid || verified == nil {
		return *last, nil
	}

	tail := *verified
	tail.res.VerifiedAt = last.VerifiedAt
	if err := l.verifyAfter(ctx, &tail, tail.res.LastSeq); err != nil {
		return VerificationResult{}, err
	}
	if err := l.checkNotTruncated(ctx, &tail, verified); err != nil {
		return VerificationResult{}, err
	}
	l.remember(&tail, false)
	return tail.result(), nil
}

// verifyAfter checks every event after seq.
func (l *Logger) verifyAfter(ctx context.Context, v *chainVerifier, seq int64) error {
	err := l.eachEvent(ctx, seq, math.MaxInt64, func(ev Event) error {
		if !v.step(ev) {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return nil
	}
	return err
}

// errStop ends eachEvent early.
var errStop = errors.New("stop")

// eachEvent calls fn for every event after one, up to and including another, in their order. It ends with the first error of fn.
func (l *Logger) eachEvent(ctx context.Context, after, last int64, fn func(Event) error) error {
	for {
		count := 0
		rows, err := l.read.QueryContext(ctx, `
			SELECT seq, event_id, timestamp, action, outcome, severity,
				actor_id, actor_email, actor_role,
				target_id, target_name, session_id, grant_id,
				client_ip, reason, ticket_ref, details_json,
				prev_hash, event_hash, hmac_sig
			FROM audit_events
			WHERE seq > ? AND seq <= ?
			ORDER BY seq ASC
			LIMIT ?`, after, last, pageSize)
		if err != nil {
			return fmt.Errorf("query audit chain: %w", err)
		}
		for rows.Next() {
			ev, err := scanEventRaw(rows)
			if err != nil {
				rows.Close()
				return err
			}
			count++
			after = ev.Seq
			if err := fn(ev); err != nil {
				rows.Close()
				return err
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("iterate audit chain: %w", err)
		}
		if count < pageSize {
			return nil
		}
	}
}

// checkNotTruncated confirms that the last event this process verified is still there, unchanged. A
// ledger that was cut short, or rebuilt from the start, is otherwise a valid chain in its own right.
func (l *Logger) checkNotTruncated(ctx context.Context, v, earlier *chainVerifier) error {
	if !v.res.Valid || earlier == nil || earlier.res.LastSeq == 0 {
		return nil
	}
	var hash string
	err := l.read.QueryRowContext(ctx, `SELECT event_hash FROM audit_events WHERE seq = ?`, earlier.res.LastSeq).Scan(&hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check audit chain head: %w", err)
	}
	if hash != earlier.res.HeadHash {
		v.res.Valid = false
		v.res.BrokenAtSeq = earlier.res.LastSeq
		v.res.Error = fmt.Sprintf("event %d was verified earlier and has since been removed or rewritten", earlier.res.LastSeq)
	}
	return nil
}

func (l *Logger) remember(v *chainVerifier, full bool) {
	l.verifyMu.Lock()
	defer l.verifyMu.Unlock()
	res := v.result()
	if full {
		l.lastVerifyAt = time.Now().UTC()
	}
	if full || !res.Valid {
		l.lastVerify = &res
	}
	if res.Valid && (l.verified == nil || res.LastSeq > l.verified.res.LastSeq) {
		kept := *v
		l.verified = &kept
	}
}

// VerifyChain validates the entire hash chain stored in SQLite from sequence 1 to head
// with O(1) memory overhead.
func (l *Logger) VerifyChain(ctx context.Context) (VerificationResult, error) {
	res, _, _, err := l.verifyChainWithHead(ctx)
	return res, err
}

func (l *Logger) verifyChainWithHead(ctx context.Context) (VerificationResult, string, string, error) {
	l.verifyMu.RLock()
	earlier := l.verified
	l.verifyMu.RUnlock()

	v := newChainVerifier(l.hmacKey)
	if err := l.verifyAfter(ctx, v, math.MinInt64); err != nil {
		return VerificationResult{}, "", "", err
	}
	if err := l.checkNotTruncated(ctx, v, earlier); err != nil {
		return VerificationResult{}, "", "", err
	}
	l.remember(v, true)
	return v.result(), v.lastEventID, v.lastEventTS, nil
}

type chainVerifier struct {
	hmacKey      []byte
	res          VerificationResult
	expectedSeq  int64
	expectedPrev string
	started      bool
	lastEventID  string
	lastEventTS  string
}

func newChainVerifier(hmacKey []byte) *chainVerifier {
	return &chainVerifier{
		hmacKey: hmacKey,
		res: VerificationResult{
			Valid:       true,
			HMACChecked: len(hmacKey) > 0,
			HeadHash:    GenesisPrevHash,
			VerifiedAt:  store.FormatTime(store.NowUTC()),
		},
		expectedSeq:  1,
		expectedPrev: GenesisPrevHash,
	}
}

func (v *chainVerifier) step(ev Event) bool {
	if !v.started {
		v.started = true
		v.res.FirstSeq = ev.Seq
	}
	if ev.Seq != v.expectedSeq {
		v.res.Valid = false
		v.res.BrokenAtSeq = ev.Seq
		v.res.Error = fmt.Sprintf("sequence gap or out-of-order entry: expected seq %d, got %d", v.expectedSeq, ev.Seq)
		return false
	}
	if ev.PrevHash != v.expectedPrev {
		v.res.Valid = false
		v.res.BrokenAtSeq = ev.Seq
		v.res.Error = fmt.Sprintf("broken hash link at seq %d: expected prev_hash %s, got %s", ev.Seq, v.expectedPrev, ev.PrevHash)
		return false
	}
	computed, err := ComputeHash(ev)
	if err != nil {
		v.res.Valid = false
		v.res.BrokenAtSeq = ev.Seq
		v.res.Error = fmt.Sprintf("failed to recompute hash at seq %d: %v", ev.Seq, err)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(computed), []byte(ev.EventHash)) != 1 {
		v.res.Valid = false
		v.res.BrokenAtSeq = ev.Seq
		v.res.Error = fmt.Sprintf("tampered content at seq %d: computed hash %s does not match stored %s", ev.Seq, computed, ev.EventHash)
		return false
	}
	// Events written before signing was turned on have no signature. After the first signed event, all must.
	if len(v.hmacKey) > 0 && (ev.HMACSig != "" || v.res.SignedFromSeq > 0) {
		if v.res.SignedFromSeq == 0 {
			v.res.SignedFromSeq = ev.Seq
		}
		expectedHMAC := ComputeHMAC(ev.EventHash, v.hmacKey)
		if !hmac.Equal([]byte(expectedHMAC), []byte(ev.HMACSig)) {
			v.res.Valid = false
			v.res.BrokenAtSeq = ev.Seq
			v.res.Error = fmt.Sprintf("invalid HMAC signature at seq %d", ev.Seq)
			return false
		}
	}

	v.res.TotalEvents++
	v.res.LastSeq = ev.Seq
	v.res.HeadHash = ev.EventHash
	v.lastEventID = ev.EventID
	v.lastEventTS = ev.Timestamp
	v.expectedSeq++
	v.expectedPrev = ev.EventHash
	return true
}

func (v *chainVerifier) result() VerificationResult {
	res := v.res
	if res.Valid && len(v.hmacKey) > 0 && res.TotalEvents > 0 && res.SignedFromSeq == 0 {
		res.Valid = false
		res.BrokenAtSeq = res.LastSeq
		res.Error = "a signing key is configured, but no event in the ledger is signed"
	}
	return res
}

// VerifyEvents validates an ordered slice of audit events against hash-chain and optional HMAC rules.
func VerifyEvents(events []Event, hmacKey []byte) VerificationResult {
	v := newChainVerifier(hmacKey)
	for _, ev := range events {
		if !v.step(ev) {
			break
		}
	}
	return v.result()
}

// VerifyJSONL reads an exported JSON-lines audit stream and verifies its hash chain in O(1) memory.
func VerifyJSONL(r io.Reader, hmacKey []byte) (VerificationResult, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	v := newChainVerifier(hmacKey)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec SentinelRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return VerificationResult{}, fmt.Errorf("parse line %d: %w", lineNum, err)
		}
		ev, err := rec.ToEvent()
		if err != nil {
			return VerificationResult{}, fmt.Errorf("convert line %d: %w", lineNum, err)
		}
		if !v.step(ev) {
			return v.result(), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return VerificationResult{}, fmt.Errorf("read audit stream: %w", err)
	}
	return v.result(), nil
}

// VerifyEventSubsetJSONL verifies a session- or grant-filtered JSONL subset of audit events
// (such as audit-events.jsonl inside a forensic Session Evidence Bundle ZIP) in O(1) memory.
// Every event's SHA-256 self-hash and optional HMAC signature are verified, and consecutive
// sequence numbers are additionally verified for exact prev_hash linkage.
func VerifyEventSubsetJSONL(r io.Reader, hmacKey []byte) (VerificationResult, error) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 4*1024*1024)

	res := VerificationResult{
		Valid:       true,
		HMACChecked: len(hmacKey) > 0,
		VerifiedAt:  store.FormatTime(store.NowUTC()),
	}
	var prevSeq int64
	var prevEventHash string
	hasPrev := false
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec SentinelRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return VerificationResult{}, fmt.Errorf("parse line %d: %w", lineNum, err)
		}
		ev, err := rec.ToEvent()
		if err != nil {
			return VerificationResult{}, fmt.Errorf("convert line %d: %w", lineNum, err)
		}
		if ev.Seq < 1 {
			res.Valid = false
			res.BrokenAtSeq = ev.Seq
			res.Error = fmt.Sprintf("invalid sequence number %d (must be >= 1)", ev.Seq)
			return res, nil
		}
		if ev.Seq == 1 && ev.PrevHash != GenesisPrevHash {
			res.Valid = false
			res.BrokenAtSeq = ev.Seq
			res.Error = fmt.Sprintf("invalid genesis prev_hash at seq 1: expected %s, got %s", GenesisPrevHash, ev.PrevHash)
			return res, nil
		}
		if hasPrev {
			if ev.Seq <= prevSeq {
				res.Valid = false
				res.BrokenAtSeq = ev.Seq
				res.Error = fmt.Sprintf("non-monotonic sequence order: %d after %d", ev.Seq, prevSeq)
				return res, nil
			}
			if ev.Seq == prevSeq+1 && ev.PrevHash != prevEventHash {
				res.Valid = false
				res.BrokenAtSeq = ev.Seq
				res.Error = fmt.Sprintf("broken prev_hash link between adjacent seq %d and %d", prevSeq, ev.Seq)
				return res, nil
			}
		} else {
			res.FirstSeq = ev.Seq
		}

		expectedHash, err := ComputeHash(ev)
		if err != nil {
			res.Valid = false
			res.BrokenAtSeq = ev.Seq
			res.Error = err.Error()
			return res, nil
		}
		if subtle.ConstantTimeCompare([]byte(ev.EventHash), []byte(expectedHash)) != 1 {
			res.Valid = false
			res.BrokenAtSeq = ev.Seq
			res.Error = fmt.Sprintf("event_hash mismatch at seq %d: stored %s != computed %s", ev.Seq, ev.EventHash, expectedHash)
			return res, nil
		}
		if len(hmacKey) > 0 {
			expectedHMAC := ComputeHMAC(ev.EventHash, hmacKey)
			if !hmac.Equal([]byte(expectedHMAC), []byte(ev.HMACSig)) {
				res.Valid = false
				res.BrokenAtSeq = ev.Seq
				res.Error = fmt.Sprintf("invalid HMAC signature at seq %d", ev.Seq)
				return res, nil
			}
		}
		res.TotalEvents++
		res.LastSeq = ev.Seq
		res.HeadHash = ev.EventHash
		prevSeq = ev.Seq
		prevEventHash = ev.EventHash
		hasPrev = true
	}
	if err := scanner.Err(); err != nil {
		return VerificationResult{}, fmt.Errorf("read audit subset stream: %w", err)
	}
	return res, nil
}

func scanEventRaw(scanner interface{ Scan(...any) error }) (Event, error) {
	var ev Event
	if err := scanner.Scan(
		&ev.Seq, &ev.EventID, &ev.Timestamp, &ev.Action, &ev.Outcome, &ev.Severity,
		&ev.ActorID, &ev.ActorEmail, &ev.ActorRole,
		&ev.TargetID, &ev.TargetName, &ev.SessionID, &ev.GrantID,
		&ev.ClientIP, &ev.Reason, &ev.TicketRef, &ev.DetailsJSON,
		&ev.PrevHash, &ev.EventHash, &ev.HMACSig,
	); err != nil {
		return Event{}, fmt.Errorf("scan audit event: %w", err)
	}
	return ev, nil
}

func scanEvent(scanner interface{ Scan(...any) error }) (Event, error) {
	ev, err := scanEventRaw(scanner)
	if err != nil {
		return Event{}, err
	}
	return withDetails(ev), nil
}

// withDetails fills in Details from the text that the database has. Checking a chain does not need them.
func withDetails(ev Event) Event {
	if ev.DetailsJSON != "" && ev.DetailsJSON != "{}" {
		var m map[string]any
		if err := json.Unmarshal([]byte(ev.DetailsJSON), &m); err == nil {
			ev.Details = m
		}
	}
	return ev
}

func defaultSeverity(action, outcome string) string {
	switch action {
	case "session.killed", "access.revoked":
		return "high"
	case "auth.login_failed":
		return "medium"
	case "credential.created", "credential.rotated", "credential.deleted", "target.deleted":
		return "medium"
	}
	if outcome == "denied" || outcome == "refused" {
		return "medium"
	}
	if outcome == "failed" {
		return "low"
	}
	return "info"
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
