package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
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
	"unicode"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

const maxDeliveryHistory = 25

// Config configures real-time outbound webhook alerting (JSON, Slack, or Microsoft Teams).
type Config struct {
	Endpoint        string
	Format          string   // "json" (default), "slack", or "teams"
	Secret          string   // optional HMAC-SHA256 signing secret
	Events          []string // optional exact or prefix-wildcard (e.g. "system.*") event subscription filter
	BaseURL         string
	OrgName         string
	ShutdownTimeout time.Duration // max wall-clock time Close() waits for in-flight & queued alerts (default 8s)
	HTTPClient      *http.Client
	Retries         []time.Duration // waits before an alert is tried again after an outage; nil means the default
}

// DeliveryRecord captures one recent outbound webhook delivery outcome for SOC observability.
type DeliveryRecord struct {
	Timestamp  string `json:"timestamp"`
	Action     string `json:"action"`
	TargetName string `json:"target_name,omitempty"`
	ActorEmail string `json:"actor_email,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Attempts   int    `json:"attempts"`
	DurationMS int64  `json:"duration_ms"`
	Success    bool   `json:"success"`
	Error      string `json:"error,omitempty"`
}

// Status summarises outbound webhook alerting configuration and delivery counters.
type Status struct {
	Configured       bool             `json:"configured"`
	Format           string           `json:"format"`
	Signed           bool             `json:"signed"`
	SubscribedEvents []string         `json:"subscribed_events,omitempty"`
	SentCount        int64            `json:"sent_count"`
	FailedCount      int64            `json:"failed_count"`
	WaitingCount     int64            `json:"waiting_count"` // alerts that are still to be sent
	DroppedCount     int64            `json:"dropped_count"` // alerts that did not fit into the queue
	LastSentAt       string           `json:"last_sent_at,omitempty"`
	LastError        string           `json:"last_error,omitempty"`
	RecentDeliveries []DeliveryRecord `json:"recent_deliveries,omitempty"`
}

// Dispatcher asynchronously delivers high-signal Sliprail security and approval alerts to a webhook endpoint.
type Dispatcher struct {
	cfg    Config
	audit  *audit.Logger
	client *http.Client
	mailer *Mailer

	ch          chan audit.Event
	stopCh      chan struct{}
	doneCh      chan struct{}
	retries     sync.WaitGroup
	drainCtx    context.Context
	cancelDrain context.CancelFunc
	once        sync.Once

	mu               sync.RWMutex
	stopped          bool      // nothing is taken from the queue any more
	down             bool      // the endpoint did not take the last alert, but may later
	refusedAt        time.Time // of the last alert that the SIEM refused events
	sentCount        int64
	failedCount      int64
	waitingCount     int64
	droppedCount     int64
	lastSentAt       string
	lastError        string
	recentDeliveries []DeliveryRecord
}

var alertTitles = map[string]string{
	"access.requested":                  "Access Request Waiting for Approval",
	"access.request_waiting":            "MEDIUM: Access Request Is Still Waiting for a Decision",
	"access.review_waiting":             "HIGH: Nobody Has Reviewed Emergency Access Yet",
	"access.extended":                   "MEDIUM: Access Extended",
	"access.ip_denied":                  "HIGH: Access Refused From a Network That Is Not Allowed",
	"access.principal_denied":           "HIGH: Access Refused for Someone Not Allowed on the Target",
	"access.window_denied":              "MEDIUM: Access Refused Outside Allowed Hours",
	"access.break_glass_invoked":        "CRITICAL: Emergency (Break-Glass) Access Used",
	"session.command_flagged":           "HIGH: Risky Command Run in a Session",
	"session.policy_killed":             "CRITICAL: Session Ended by a Command Rule",
	"session.k8s_request_refused":       "HIGH: Kubernetes Request Refused",
	"session.killed":                    "HIGH: Session Ended Early",
	"session.recording_cap_reached":     "HIGH: Session Ended Because Its Recording Was Too Large",
	"session.recording_missing":         "HIGH: Session Recording Missing",
	"session.exclusive_conflict":        "MEDIUM: Session Refused Because the Target Is in Use",
	"session.capacity_refused":          "MEDIUM: Session Refused Because the Session Limit Was Reached",
	"session.bastion_channel_refused":   "HIGH: SSH Tunnel or Other Channel Refused",
	"session.bastion_rate_limited":      "MEDIUM: Too Many SSH Connections From One Address",
	"session.host_key_unpinned_refused": "HIGH: Session Refused Because the Host Key Is Not Pinned",
	"session.rdp_clipboard_blocked":     "MEDIUM: Copy and Paste Blocked on a Tier 0 Desktop",
	"session.recording_path_rejected":   "CRITICAL: Recording Refused Because It Is Outside the Recordings Folder",
	"recordings.prune_path_rejected":    "CRITICAL: Recording Not Deleted Because It Is Outside the Recordings Folder",
	"session.recovered":                 "HIGH: Session Interrupted by a Server Restart",
	"sessions.recordings_verified":      "CRITICAL: Recording Changed or Missing",
	"targets.health_checked":            "HIGH: Target Check Found a Changed Host Key or a Failure",
	"ssh_ca.initialised":                "HIGH: SSH Certificates Turned On",
	"ssh_ca.rotated":                    "HIGH: SSH Certificate Signing Key Replaced",
	"ssh_ca.cert_revoked":               "HIGH: SSH Certificate Revoked",
	"vault.master_key_rotated":          "MEDIUM: Vault Key Replaced",
	"audit.signing_enabled":             "HIGH: Audit Log Signing Turned On",
	"audit.siem_refused":                "HIGH: The SIEM Refused Some Audit Events",
	"audit.history_changed":             "CRITICAL: Events Are Missing From the Audit Log",
	"auth.account_locked":               "HIGH: Account Locked After Failed Sign-Ins",
	"auth.mfa_disabled":                 "HIGH: Multi-Factor Authentication Turned Off for an Account",
	"auth.oidc_tenant_refused":          "HIGH: Sign-In Refused From Another Organisation",
	"auth.oidc_mfa_refused":             "HIGH: Sign-In Refused Without Multi-Factor Authentication",
	"auth.oidc_email_unverified":        "HIGH: Sign-In Refused Because the Email Address Is Not Verified",
	"auth.oidc_subject_mismatch":        "CRITICAL: Sign-In Refused Because Another Identity Owns the Account",
	"user.offboard_access_revoked":      "HIGH: All Access Removed for a Disabled User",
	"user.admin_recovered":              "CRITICAL: Administrator Access Recovered From the Server",
	"user.access_suspended":             "HIGH: Account Suspended for Inactivity or Overdue Review",
	"user.password_reset":               "HIGH: Password Reset by an Administrator",
	"token.created":                     "MEDIUM: API Token Created",
	"token.revoked":                     "MEDIUM: API Token Revoked",
	"rdp.ticket_redeem_denied":          "HIGH: Wrong Secret From a Remote Desktop Gateway",
	"rdp.ticket_redeem_failed":          "HIGH: Remote Desktop Ticket Refused",
	"credential.host_refused":           "HIGH: Stored Credential Refused for Another Host",
	"credential.delete_refused":         "MEDIUM: Credential Not Deleted Because Targets Use It",
	"cli.ticket_verify_denied":          "HIGH: Wrong Secret When Checking a CLI Ticket",
	"system.freeze_enabled":             "CRITICAL: All Access Frozen",
	"system.freeze_lifted":              "HIGH: Freeze Lifted",
	"notify.test":                       "Sliprail Test Alert",
}

// NewDispatcher constructs an outbound alert webhook dispatcher.
// If cfg.Endpoint is empty, the dispatcher stays inert and reports Configured=false.
func NewDispatcher(cfg Config, auditLog *audit.Logger) *Dispatcher {
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Format = strings.ToLower(strings.TrimSpace(cfg.Format))
	if cfg.Format != "slack" && cfg.Format != "teams" {
		cfg.Format = "json"
	}
	cleanedEvents := make([]string, 0, len(cfg.Events))
	for _, ev := range cfg.Events {
		trimmed := strings.ToLower(strings.TrimSpace(ev))
		if trimmed != "" {
			cleanedEvents = append(cleanedEvents, trimmed)
		}
	}
	cfg.Events = cleanedEvents
	if cfg.Retries == nil {
		cfg.Retries = []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute}
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 8 * time.Second
	}
	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	} else {
		cp := *cfg.HTTPClient
		client = &cp
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	drainCtx, cancelDrain := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:         cfg,
		audit:       auditLog,
		client:      client,
		ch:          make(chan audit.Event, 256),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		drainCtx:    drainCtx,
		cancelDrain: cancelDrain,
	}
	if cfg.Endpoint != "" {
		go d.run()
	} else {
		close(d.doneCh)
		cancelDrain()
	}
	return d
}

// RegisterRoutes attaches webhook status and admin test endpoints to the HTTP server.
func (d *Dispatcher) RegisterRoutes(mux *http.ServeMux, srv *api.Server) {
	mux.Handle("GET /api/v1/notifications/status", srv.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor, auth.RoleApprover}, d.handleStatus))
	mux.Handle("POST /api/v1/notifications/test", srv.RequireRoles([]auth.Role{auth.RoleAdmin}, d.handleTest))
	if d.mailer != nil {
		mux.Handle("POST /api/v1/notifications/test-email", srv.RequireRoles([]auth.Role{auth.RoleAdmin}, d.mailer.handleTest))
	}
}

// SetMailer adds email to the notification status and test routes. Call it before RegisterRoutes.
func (d *Dispatcher) SetMailer(m *Mailer) { d.mailer = m }

// HandleAuditEvent is a non-blocking audit listener that enqueues high-signal security events for webhook dispatch.
func (d *Dispatcher) HandleAuditEvent(ev audit.Event) {
	if d == nil || d.cfg.Endpoint == "" || ev.Action == "notify.webhook_failed" {
		return
	}
	if !d.shouldDispatch(ev) {
		return
	}
	d.mu.Lock()
	if ev.Action == "audit.siem_refused" { // there can be one for every few events of a long log, and all are in the audit log
		if time.Since(d.refusedAt) < time.Minute {
			d.mu.Unlock()
			return
		}
		d.refusedAt = time.Now()
	}
	lost := errStopped
	if !d.stopped {
		select {
		case d.ch <- ev:
			lost = nil
		default:
			lost = errors.New("too many alerts are waiting")
		}
	}
	if lost != nil {
		d.droppedCount++
		d.lastError = lost.Error()
	}
	d.mu.Unlock()
	if lost != nil {
		d.logLost(ev, outcome{err: lost})
	}
}

var errStopped = errors.New("the server stopped before this could be sent")

func (d *Dispatcher) shouldDispatch(ev audit.Event) bool {
	if len(d.cfg.Events) == 0 {
		if _, interested := alertTitles[ev.Action]; !interested {
			return false
		}
		// Routine healthy integrity/fleet sweeps stay silent by default; only page SOC on failures.
		if ev.Action == "sessions.recordings_verified" || ev.Action == "targets.health_checked" {
			return strings.EqualFold(strings.TrimSpace(ev.Outcome), "failed")
		}
		return true
	}
	lowerAction := strings.ToLower(strings.TrimSpace(ev.Action))
	for _, pat := range d.cfg.Events {
		if pat == "*" || pat == lowerAction {
			return true
		}
		if strings.HasSuffix(pat, "*") {
			prefix := strings.TrimSuffix(pat, "*")
			if strings.HasPrefix(lowerAction, prefix) {
				return true
			}
		}
	}
	return false
}

// Status returns current webhook delivery statistics, event subscription filters, and recent delivery history.
func (d *Dispatcher) Status() Status {
	if d == nil {
		return Status{Format: "json"}
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	recent := make([]DeliveryRecord, len(d.recentDeliveries))
	copy(recent, d.recentDeliveries)
	var subs []string
	if len(d.cfg.Events) > 0 {
		subs = append([]string(nil), d.cfg.Events...)
	}
	return Status{
		Configured:       d.cfg.Endpoint != "",
		Format:           d.cfg.Format,
		Signed:           d.cfg.Secret != "",
		SubscribedEvents: subs,
		SentCount:        d.sentCount,
		FailedCount:      d.failedCount,
		WaitingCount:     d.waitingCount + int64(len(d.ch)),
		DroppedCount:     d.droppedCount,
		LastSentAt:       d.lastSentAt,
		LastError:        d.lastError,
		RecentDeliveries: recent,
	}
}

// Close gives waiting alerts ShutdownTimeout to go. Those that do not are in the audit log.
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		close(d.stopCh)
		timer := time.AfterFunc(d.cfg.ShutdownTimeout, d.cancelDrain)
		<-d.doneCh
		d.retries.Wait()
		timer.Stop()
		d.cancelDrain()
	})
}

// SendTest synchronously sends a signed test notification to verify webhook reachability and formatting.
func (d *Dispatcher) SendTest(ctx context.Context, actorEmail string) error {
	if d == nil || d.cfg.Endpoint == "" {
		return errors.New("SLIPRAIL_WEBHOOK_URL is not configured")
	}
	ev := audit.Event{
		Timestamp:  store.FormatTime(store.NowUTC()),
		Action:     "notify.test",
		Outcome:    "success",
		Severity:   "info",
		ActorEmail: actorEmail,
		TargetName: "Sliprail Control Plane",
		Reason:     "Administrator initiated alert webhook verification",
		Details: map[string]any{
			"format": d.cfg.Format,
			"signed": d.cfg.Secret != "",
		},
	}
	out := d.deliver(ctx, ev)
	d.recordOutcome(ev, out)
	return out.err
}

func (d *Dispatcher) run() {
	defer close(d.doneCh)
	for {
		select {
		case ev := <-d.ch:
			d.handle(ev)
		case <-d.stopCh:
			for {
				select {
				case ev := <-d.ch:
					if d.drainCtx.Err() != nil {
						d.finish(ev, outcome{err: errStopped})
						continue
					}
					d.handle(ev)
				default:
					d.mu.Lock()
					d.stopped = len(d.ch) == 0
					done := d.stopped
					d.mu.Unlock()
					if done {
						return
					}
				}
			}
		}
	}
}

// maxWaitingAlerts limits how many alerts wait for the endpoint to come back.
const maxWaitingAlerts = 256

// handle sends an alert. If the endpoint is down, it tries again later, and the next alert does not wait for that.
func (d *Dispatcher) handle(ev audit.Event) {
	try := func() outcome {
		ctx, cancel := context.WithTimeout(d.drainCtx, 15*time.Second)
		defer cancel()
		out := d.deliver(ctx, ev)
		d.mu.Lock()
		d.down = out.err != nil && out.again
		d.mu.Unlock()
		return out
	}
	d.mu.Lock()
	// If the endpoint does not answer, each alert would hold up the queue. So this one waits with the others for a later try.
	wait := d.down && d.waitingCount > 0 && d.waitingCount < maxWaitingAlerts
	if wait {
		d.waitingCount++
	}
	d.mu.Unlock()
	var out outcome
	if !wait {
		out = try()
		d.mu.Lock()
		if wait = out.err != nil && out.again && d.waitingCount < maxWaitingAlerts; wait {
			d.waitingCount++
			d.lastError = out.err.Error()
		}
		d.mu.Unlock()
	}
	if !wait {
		d.finish(ev, out)
		return
	}
	d.retries.Go(func() {
		for _, pause := range d.cfg.Retries {
			select {
			case <-time.After(pause):
			case <-d.stopCh: // the last chance
			}
			next := try()
			next.attempts, next.took = next.attempts+out.attempts, next.took+out.took
			if out = next; out.err == nil || !out.again || d.stopping() {
				break
			}
		}
		if out.err != nil && d.drainCtx.Err() != nil {
			out.err = fmt.Errorf("%w: %w", errStopped, out.err)
		}
		d.mu.Lock()
		d.waitingCount--
		d.mu.Unlock()
		d.finish(ev, out)
	})
}

func (d *Dispatcher) stopping() bool {
	select {
	case <-d.stopCh:
		return true
	default:
		return false
	}
}

// finish notes what became of an alert. One that did not get through is in the audit log, so someone can find it.
func (d *Dispatcher) finish(ev audit.Event, out outcome) {
	d.recordOutcome(ev, out)
	d.logLost(ev, out)
}

func (d *Dispatcher) logLost(ev audit.Event, out outcome) {
	if out.err != nil && d.audit != nil {
		_, _ = d.audit.Record(context.Background(), audit.Entry{Action: "notify.webhook_failed", Outcome: "failed", Severity: "medium",
			ActorEmail: "system:webhook", ActorRole: "system", GrantID: ev.GrantID, SessionID: ev.SessionID, TargetID: ev.TargetID, TargetName: ev.TargetName,
			Reason: out.err.Error(), Details: map[string]any{"event": ev.Action, "event_id": ev.EventID, "attempts": out.attempts}})
	}
}

// outcome is what became of an attempt to send an alert.
type outcome struct {
	status, attempts int
	took             time.Duration
	err              error
	again            bool // it can work later
}

// deliver sends an alert, and tries twice more if the endpoint is only busy for a moment.
func (d *Dispatcher) deliver(ctx context.Context, ev audit.Event) (out outcome) {
	started := time.Now()
	defer func() { out.took = time.Since(started) }()
	body, err := d.formatPayload(ev)
	if err != nil {
		return outcome{attempts: 1, err: err}
	}

	backoff := 150 * time.Millisecond
	nextWait := time.Duration(0)
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return out
			case <-time.After(cmp.Or(nextWait, backoff)):
				backoff *= 2
				nextWait = 0
			}
		}
		out.attempts, out.again = attempt+1, true
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.cfg.Endpoint, bytes.NewReader(body))
		if err != nil {
			out.err, out.again = audit.RedactError(err, d.cfg.Endpoint), false
			return out
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("User-Agent", "Sliprail-PAM-Notifier/1.0")
		req.Header.Set("X-Sliprail-Event", sanitiseHeaderValue(ev.Action))
		req.Header.Set("X-Sliprail-Timestamp", sanitiseHeaderValue(ev.Timestamp))
		if d.cfg.Secret != "" {
			req.Header.Set("X-Sliprail-Signature", ComputeSignature(body, d.cfg.Secret))
		}

		resp, err := d.client.Do(req)
		if err != nil {
			out.err = audit.RedactError(err, d.cfg.Endpoint)
			continue
		}
		retryAfter := resp.Header.Get("Retry-After")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		out.status, out.err = resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			out.err = nil
			return out
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			out.err, out.again = fmt.Errorf("webhook returned redirect (HTTP %d); redirects are blocked to prevent alert exfiltration", resp.StatusCode), false
			return out
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
			nextWait = parseRetryAfterDuration(retryAfter, backoff)
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			out.again = false
			return out
		}
	}
	return out
}

func (d *Dispatcher) recordOutcome(ev audit.Event, out outcome) {
	nowStr := store.FormatTime(store.NowUTC())
	success, err := out.err == nil, out.err
	rec := DeliveryRecord{
		Timestamp:  nowStr,
		Action:     ev.Action,
		TargetName: ev.TargetName,
		ActorEmail: ev.ActorEmail,
		StatusCode: out.status,
		Attempts:   out.attempts,
		DurationMS: out.took.Milliseconds(),
		Success:    success,
	}
	if err != nil {
		rec.Error = err.Error()
	}

	d.mu.Lock()
	if success {
		d.sentCount++
		d.lastSentAt = nowStr
		d.lastError = ""
	} else {
		d.failedCount++
		if err != nil {
			d.lastError = err.Error()
		}
	}
	d.recentDeliveries = append([]DeliveryRecord{rec}, d.recentDeliveries...)
	if len(d.recentDeliveries) > maxDeliveryHistory {
		d.recentDeliveries = d.recentDeliveries[:maxDeliveryHistory]
	}
	d.mu.Unlock()
}

func (d *Dispatcher) formatPayload(ev audit.Event) ([]byte, error) {
	title := alertTitles[ev.Action]
	if title == "" {
		title = "Sliprail Security Event: " + ev.Action
	}
	if ev.Action == "session.command_flagged" && ev.Severity == "medium" {
		title = "MEDIUM: Something Typed Was Left Out of a Command Log"
	}
	org := d.cfg.OrgName
	if org == "" {
		org = "Sliprail PAM"
	}

	consoleURL := deepLinkForEvent(d.cfg.BaseURL, ev)

	switch d.cfg.Format {
	case "slack":
		safeOrg := escapeSlackMrkdwn(org)
		safeActor := escapeSlackMrkdwn(fallback(ev.ActorEmail, "system"))
		safeTarget := escapeSlackMrkdwn(fallback(ev.TargetName, "-"))
		safeSeverity := escapeSlackCode(strings.ToUpper(ev.Severity))
		lines := []string{
			fmt.Sprintf("*%s*", escapeSlackMrkdwn(title)),
			fmt.Sprintf("*Organisation:* %s | *Severity:* `%s` | *Action:* `%s`", safeOrg, safeSeverity, escapeSlackCode(ev.Action)),
			fmt.Sprintf("*Actor:* %s | *Target:* %s", safeActor, safeTarget),
		}
		if ev.TicketRef != "" {
			lines = append(lines, fmt.Sprintf("*Ticket:* `%s`", escapeSlackCode(ev.TicketRef)))
		}
		if ev.Reason != "" {
			lines = append(lines, fmt.Sprintf("*Reason:* %s", escapeSlackMrkdwn(truncateCardField(ev.Reason, 500))))
		}
		if consoleURL != "" {
			lines = append(lines, fmt.Sprintf("*Console:* <%s|Open in Sliprail Console>", escapeSlackMrkdwn(consoleURL)))
		}
		payload := map[string]any{
			"text": fmt.Sprintf("[%s] %s (%s -> %s)", escapeSlackMrkdwn(strings.ToUpper(ev.Severity)), escapeSlackMrkdwn(title), safeActor, safeTarget),
			"blocks": []map[string]any{
				{
					"type": "section",
					"text": map[string]string{
						"type": "mrkdwn",
						"text": strings.Join(lines, "\n"),
					},
				},
			},
		}
		return json.Marshal(payload)

	case "teams":
		facts := []map[string]string{
			{"title": "Organisation", "value": escapeTeamsMarkdown(org)},
			{"title": "Severity", "value": escapeTeamsMarkdown(strings.ToUpper(ev.Severity))},
			{"title": "Action", "value": escapeTeamsMarkdown(ev.Action)},
			{"title": "Actor", "value": escapeTeamsMarkdown(fallback(ev.ActorEmail, "system"))},
			{"title": "Target", "value": escapeTeamsMarkdown(fallback(ev.TargetName, "-"))},
		}
		if ev.TicketRef != "" {
			facts = append(facts, map[string]string{"title": "Ticket", "value": escapeTeamsMarkdown(ev.TicketRef)})
		}
		if ev.Reason != "" {
			facts = append(facts, map[string]string{"title": "Reason", "value": escapeTeamsMarkdown(truncateCardField(ev.Reason, 500))})
		}
		if consoleURL != "" {
			facts = append(facts, map[string]string{"title": "Console", "value": consoleURL})
		}
		color := "default"
		if ev.Severity == "critical" || ev.Severity == "high" {
			color = "attention"
		}
		content := map[string]any{
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
			"type":    "AdaptiveCard",
			"version": "1.4",
			"body": []map[string]any{
				{
					"type":   "TextBlock",
					"size":   "Medium",
					"weight": "Bolder",
					"color":  color,
					"text":   escapeTeamsMarkdown(title),
				},
				{
					"type":  "FactSet",
					"facts": facts,
				},
			},
		}
		if consoleURL != "" {
			content["actions"] = []map[string]string{
				{
					"type":  "Action.OpenUrl",
					"title": "Open in Sliprail Console",
					"url":   consoleURL,
				},
			}
		}
		card := map[string]any{
			"type": "message",
			"attachments": []map[string]any{
				{
					"contentType": "application/vnd.microsoft.card.adaptive",
					"content":     content,
				},
			},
		}
		return json.Marshal(card)

	default:
		payload := map[string]any{
			"event":        ev.Action,
			"title":        title,
			"severity":     ev.Severity,
			"outcome":      ev.Outcome,
			"organisation": org,
			"console_url":  consoleURL,
			"timestamp":    ev.Timestamp,
			"actor_email":  ev.ActorEmail,
			"actor_role":   ev.ActorRole,
			"target_name":  ev.TargetName,
			"session_id":   ev.SessionID,
			"grant_id":     ev.GrantID,
			"ticket_ref":   ev.TicketRef,
			"reason":       ev.Reason,
			"event_hash":   ev.EventHash,
			"details":      ev.Details,
		}
		return json.Marshal(payload)
	}
}

// ComputeSignature generates the X-Sliprail-Signature header value ("sha256=<hex>").
func ComputeSignature(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature validates an incoming X-Sliprail-Signature header in constant time.
func VerifySignature(body []byte, secret, header string) bool {
	if secret == "" || !strings.HasPrefix(header, "sha256=") {
		return false
	}
	expected := ComputeSignature(body, secret)
	return hmac.Equal([]byte(expected), []byte(header))
}

func (d *Dispatcher) handleStatus(w http.ResponseWriter, _ *http.Request) {
	status := map[string]any{"webhook": d.Status()}
	if d.mailer != nil {
		status["email"] = d.mailer.Status()
	}
	api.WriteJSON(w, http.StatusOK, status)
}

func (d *Dispatcher) handleTest(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	if d == nil || d.cfg.Endpoint == "" {
		api.WriteError(w, http.StatusBadRequest, "SLIPRAIL_WEBHOOK_URL is not configured")
		return
	}
	if err := d.SendTest(r.Context(), u.Email); err != nil {
		api.WriteError(w, http.StatusBadGateway, "webhook test delivery failed: "+err.Error())
		return
	}
	if d.audit != nil {
		_, _ = d.audit.Record(r.Context(), audit.Entry{
			Action:     "notifications.tested",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    u.ID,
			ActorEmail: u.Email,
			ActorRole:  string(u.Role),
			ClientIP:   auth.ClientIP(r),
			Details:    map[string]any{"format": d.cfg.Format, "signed": d.cfg.Secret != ""},
		})
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"sent": true, "webhook": d.Status()})
}

func deepLinkForEvent(baseURL string, ev audit.Event) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	for _, r := range base {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || strings.ContainsRune("|<>[]()\"'`\\", r) {
			return ""
		}
	}
	switch {
	case strings.HasPrefix(ev.Action, "access."):
		return base + "/?tab=requests"
	case strings.HasPrefix(ev.Action, "session.") || strings.HasPrefix(ev.Action, "sessions.") || strings.HasPrefix(ev.Action, "recordings."):
		return base + "/?tab=sessions"
	case strings.HasPrefix(ev.Action, "targets.") || strings.HasPrefix(ev.Action, "target."):
		return base + "/?tab=targets"
	case strings.HasPrefix(ev.Action, "vault.") || strings.HasPrefix(ev.Action, "ssh_ca.") || strings.HasPrefix(ev.Action, "credential."):
		return base + "/?tab=vault"
	case strings.HasPrefix(ev.Action, "auth.") || strings.HasPrefix(ev.Action, "user.") || strings.HasPrefix(ev.Action, "token."):
		return base + "/?tab=users"
	case strings.HasPrefix(ev.Action, "audit.") || strings.HasPrefix(ev.Action, "rdp.") || strings.HasPrefix(ev.Action, "cli."):
		return base + "/?tab=audit"
	case strings.HasPrefix(ev.Action, "system."):
		return base + "/?tab=overview"
	default:
		return base
	}
}

func fallback(val, def string) string {
	if strings.TrimSpace(val) == "" {
		return def
	}
	return val
}

func escapeSlackMrkdwn(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func escapeSlackCode(s string) string {
	return escapeSlackMrkdwn(strings.ReplaceAll(s, "`", "'"))
}

// escapeTeamsMarkdown neutralises Adaptive Card CommonMark link, mention, and formatting syntax in untrusted fields.
func escapeTeamsMarkdown(s string) string {
	return strings.NewReplacer(
		`\`, `\\`,
		`[`, `\[`,
		`]`, `\]`,
		`<`, `\<`,
		`>`, `\>`,
		`*`, `\*`,
		`_`, `\_`,
		"`", "\\`",
	).Replace(s)
}

func sanitiseHeaderValue(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

func parseRetryAfterDuration(raw string, fallback time.Duration) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	const maxRetryAfter = 5 * time.Second
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			if d > maxRetryAfter {
				return maxRetryAfter
			}
			return d
		}
	}
	return fallback
}

func truncateCardField(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}
