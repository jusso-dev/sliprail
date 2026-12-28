package notify_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/notify"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestWebhookSignatureFormatsRetriesAndAuditDispatch(t *testing.T) {
	const secret = "sliprail-webhook-hmac-secret"

	type receivedReq struct {
		Event     string
		Signature string
		Body      []byte
	}
	var (
		mu       sync.Mutex
		received []receivedReq
		attempts atomic.Int32
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		// Fail first attempt with 503 to verify retry backoff succeeds.
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		received = append(received, receivedReq{
			Event:     r.Header.Get("X-Sliprail-Event"),
			Signature: r.Header.Get("X-Sliprail-Signature"),
			Body:      body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "notify.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint: receiver.URL,
		Format:   "json",
		Secret:   secret,
		BaseURL:  "https://pam.acme.demo",
		OrgName:  "Acme IT AU",
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	ctx := context.Background()
	// Low-noise event should NOT trigger outbound webhook.
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "auth.login",
		ActorEmail: "alice.operator@acme.demo",
	})
	// Critical break-glass and high-risk command events MUST trigger signed webhooks.
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "access.break_glass_invoked",
		Severity:   "critical",
		ActorEmail: "alice.operator@acme.demo",
		TargetName: "syd-prod-bastion-01",
		TicketRef:  "INC-2026-9911",
		Reason:     "Emergency outage response",
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "session.command_flagged",
		Severity:   "high",
		ActorEmail: "alice.operator@acme.demo",
		TargetName: "syd-prod-bastion-01",
		Reason:     "Sensitive credential store access",
	})

	// Closing flushes all queued alerts cleanly.
	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook alerts (ignoring auth.login), got %d", len(received))
	}
	if received[0].Event != "access.break_glass_invoked" || received[1].Event != "session.command_flagged" {
		t.Fatalf("unexpected webhook events: %s, %s", received[0].Event, received[1].Event)
	}
	for i, req := range received {
		if !notify.VerifySignature(req.Body, secret, req.Signature) {
			t.Fatalf("webhook %d failed HMAC signature verification: sig=%q", i, req.Signature)
		}
		if notify.VerifySignature(append(req.Body, 'x'), secret, req.Signature) {
			t.Fatalf("tampered body unexpectedly passed signature verification")
		}
		if notify.VerifySignature(req.Body, "wrong-secret", req.Signature) {
			t.Fatalf("wrong secret unexpectedly passed signature verification")
		}
	}
	if !strings.Contains(string(received[0].Body), `"INC-2026-9911"`) || !strings.Contains(string(received[0].Body), `"https://pam.acme.demo/?tab=requests"`) {
		t.Fatalf("expected ticket_ref and requests deep-link in JSON payload: %s", string(received[0].Body))
	}
	if !strings.Contains(string(received[1].Body), `"https://pam.acme.demo/?tab=sessions"`) {
		t.Fatalf("expected sessions deep-link in JSON payload: %s", string(received[1].Body))
	}

	status := disp.Status()
	if !status.Configured || !status.Signed || status.SentCount != 2 || status.FailedCount != 0 {
		t.Fatalf("unexpected dispatcher status: %+v", status)
	}
}

func TestWebhookSlackAndTeamsFormatsAndAPIRoutes(t *testing.T) {
	ctx := context.Background()
	for _, format := range []string{"slack", "teams"} {
		t.Run(format, func(t *testing.T) {
			var capturedBody []byte
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedBody, _ = io.ReadAll(r.Body)
				r.Body.Close()
				w.WriteHeader(http.StatusOK)
			}))
			defer receiver.Close()

			tmpDir := t.TempDir()
			st, err := store.Open(filepath.Join(tmpDir, "api.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer st.Close()

			key := make([]byte, 32)
			_, _ = rand.Read(key)
			cfg := &config.Config{
				BaseURL:       "http://127.0.0.1",
				OrgName:       "Acme IT AU",
				AuthMode:      config.AuthModeLocal,
				DemoMode:      true,
				SessionTTL:    time.Hour,
				RecordingsDir: filepath.Join(tmpDir, "recordings"),
				VaultKey:      key,
			}
			auditLog := audit.NewLogger(st, nil)
			authSvc := auth.NewService(st, cfg, auditLog)
			_ = authSvc.SeedDemoUsers(ctx)
			c, _ := vault.NewCipher(key)
			credBroker := broker.NewBroker(st, c, auditLog)
			pamSvc := pam.NewService(st, auditLog, false, key)
			disp := notify.NewDispatcher(notify.Config{
				Endpoint: receiver.URL,
				Format:   format,
				BaseURL:  cfg.BaseURL,
				OrgName:  cfg.OrgName,
			}, auditLog)
			defer disp.Close()

			srv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, disp.RegisterRoutes)

			demoCookie := func(email string) *http.Cookie {
				b, _ := json.Marshal(map[string]string{"email": email})
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/demo", bytes.NewReader(b)))
				for _, ck := range rec.Result().Cookies() {
					if ck.Name == auth.SessionCookieName {
						return ck
					}
				}
				t.Fatalf("missing cookie for %s", email)
				return nil
			}
			adminCk := demoCookie("carol.admin@acme.demo")
			opCk := demoCookie("alice.operator@acme.demo")

			// Operator cannot test webhook (403).
			opReq := httptest.NewRequest(http.MethodPost, "/api/v1/notifications/test", nil)
			opReq.AddCookie(opCk)
			opRec := httptest.NewRecorder()
			srv.ServeHTTP(opRec, opReq)
			if opRec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for operator test webhook, got %d", opRec.Code)
			}

			// Admin triggers live test webhook (200).
			admReq := httptest.NewRequest(http.MethodPost, "/api/v1/notifications/test", nil)
			admReq.AddCookie(adminCk)
			admRec := httptest.NewRecorder()
			srv.ServeHTTP(admRec, admReq)
			if admRec.Code != http.StatusOK {
				t.Fatalf("expected 200 for admin test webhook, got %d: %s", admRec.Code, admRec.Body.String())
			}

			bodyStr := string(capturedBody)
			if format == "slack" && (!strings.Contains(bodyStr, `"blocks"`) || !strings.Contains(bodyStr, `"mrkdwn"`) || !strings.Contains(bodyStr, "Open in Sliprail Console")) {
				t.Fatalf("unexpected Slack payload: %s", bodyStr)
			}
			if format == "teams" && (!strings.Contains(bodyStr, `"AdaptiveCard"`) || !strings.Contains(bodyStr, `"FactSet"`) || !strings.Contains(bodyStr, `"Action.OpenUrl"`)) {
				t.Fatalf("unexpected Teams Adaptive Card payload: %s", bodyStr)
			}

			// Status endpoint reports sent_count == 1.
			stReq := httptest.NewRequest(http.MethodGet, "/api/v1/notifications/status", nil)
			stReq.AddCookie(adminCk)
			stRec := httptest.NewRecorder()
			srv.ServeHTTP(stRec, stReq)
			if stRec.Code != http.StatusOK {
				t.Fatalf("expected 200 for status, got %d", stRec.Code)
			}
			var stOut struct {
				Webhook notify.Status `json:"webhook"`
			}
			_ = json.Unmarshal(stRec.Body.Bytes(), &stOut)
			if !stOut.Webhook.Configured || stOut.Webhook.Format != format || stOut.Webhook.SentCount != 1 {
				t.Fatalf("unexpected webhook status: %+v", stOut.Webhook)
			}
			if len(stOut.Webhook.RecentDeliveries) != 1 || !stOut.Webhook.RecentDeliveries[0].Success || stOut.Webhook.RecentDeliveries[0].StatusCode != 200 {
				t.Fatalf("expected 1 successful delivery record, got %+v", stOut.Webhook.RecentDeliveries)
			}
		})
	}
}

func TestWebhookEventFilterAndDeliveryRingBuffer(t *testing.T) {
	var failMode atomic.Bool
	var delivered []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		delivered = append(delivered, r.Header.Get("X-Sliprail-Event"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "ring.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint: srv.URL,
		Format:   "json",
		Events:   []string{"system.*", "access.break_glass_invoked"},
		BaseURL:  "https://pam.acme.demo",
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	ctx := context.Background()
	// Filtered out (not in Events filter):
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "access.requested", ActorEmail: "alice@acme.au"})
	// Matched via prefix wildcard system.* and exact access.break_glass_invoked:
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "system.freeze_enabled", ActorEmail: "carol@acme.au"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "access.break_glass_invoked", ActorEmail: "alice@acme.au"})

	// Wait deterministically for the 2 async matching events to be delivered before toggling failMode.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(delivered)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Test direct failure recording (HTTP 403 non-retried -> attempts == 1).
	failMode.Store(true)
	if err := disp.SendTest(ctx, "carol@acme.au"); err == nil {
		t.Fatalf("expected 403 error on SendTest in failMode")
	}
	failMode.Store(false)

	// Push 30 more deliveries synchronously via SendTest to verify 25-entry ring buffer cap (newest first).
	for i := 0; i < 30; i++ {
		if err := disp.SendTest(ctx, "carol@acme.au"); err != nil {
			t.Fatalf("SendTest %d failed: %v", i, err)
		}
	}
	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	for _, ev := range delivered {
		if ev == "access.requested" {
			t.Fatalf("access.requested should have been excluded by SLIPRAIL_WEBHOOK_EVENTS filter")
		}
	}

	status := disp.Status()
	if len(status.SubscribedEvents) != 2 {
		t.Fatalf("expected 2 subscribed events in status, got %+v", status.SubscribedEvents)
	}
	if len(status.RecentDeliveries) != 25 {
		t.Fatalf("expected ring buffer capped at 25 entries, got %d", len(status.RecentDeliveries))
	}
	if status.FailedCount != 1 {
		t.Fatalf("expected failed_count=1, got %d", status.FailedCount)
	}
}

func TestWebhookNewSecurityAlertsAndGreenSweepSuppression(t *testing.T) {
	type hit struct {
		Action string
		Body   string
	}
	var (
		mu   sync.Mutex
		hits []hit
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		mu.Lock()
		hits = append(hits, hit{Action: r.Header.Get("X-Sliprail-Event"), Body: string(raw)})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint: srv.URL,
		Format:   "json",
		BaseURL:  "https://pam.acme.au",
		OrgName:  "Acme IT AU",
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	ctx := context.Background()
	// Healthy sweeps must NOT page SOC by default.
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "sessions.recordings_verified", Outcome: "success", Severity: "info", ActorEmail: "dave@acme.au"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "targets.health_checked", Outcome: "success", Severity: "info", ActorEmail: "carol@acme.au"})

	// Failed sweeps and high-severity security events MUST dispatch with exact tab deep-links.
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "sessions.recordings_verified", Outcome: "failed", Severity: "critical", ActorEmail: "dave@acme.au", Reason: "Corrupted cast file"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "targets.health_checked", Outcome: "failed", Severity: "high", ActorEmail: "carol@acme.au", Reason: "Host-key drift detected"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "auth.account_locked", Outcome: "refused", Severity: "high", ActorEmail: "victim@acme.au"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "ssh_ca.cert_revoked", Outcome: "success", Severity: "high", ActorEmail: "carol@acme.au"})
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "session.host_key_unpinned_refused", Outcome: "refused", Severity: "high", ActorEmail: "alice@acme.au"})

	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 5 {
		t.Fatalf("expected strictly 5 webhook alerts (2 green sweeps suppressed), got %d: %+v", len(hits), hits)
	}
	wantLinks := map[string]string{
		"sessions.recordings_verified":      "https://pam.acme.au/?tab=sessions",
		"targets.health_checked":            "https://pam.acme.au/?tab=targets",
		"auth.account_locked":               "https://pam.acme.au/?tab=users",
		"ssh_ca.cert_revoked":               "https://pam.acme.au/?tab=vault",
		"session.host_key_unpinned_refused": "https://pam.acme.au/?tab=sessions",
	}
	for _, h := range hits {
		want, ok := wantLinks[h.Action]
		if !ok {
			t.Fatalf("unexpected action dispatched: %s", h.Action)
		}
		if !strings.Contains(h.Body, want) {
			t.Fatalf("expected %s payload to contain deep link %q, got %s", h.Action, want, h.Body)
		}
	}

	// Verify webhook dispatcher refuses HTTP 302 redirects without contacting the redirect target.
	var redirHit atomic.Bool
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer trap.Close()
	redirHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL+"/exfil", http.StatusFound)
	}))
	defer redirHook.Close()
	dispRedir := notify.NewDispatcher(notify.Config{
		Endpoint:   redirHook.URL,
		HTTPClient: redirHook.Client(),
	}, auditLog)
	defer dispRedir.Close()
	if err := dispRedir.SendTest(ctx, "carol@acme.au"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected webhook redirect refusal error, got %v", err)
	}
	if redirHit.Load() {
		t.Fatalf("webhook dispatcher followed redirect and leaked signed alert payload!")
	}
}

func TestWebhookSlackMrkdwnInjectionEscapingAndRDPClipboardAlert(t *testing.T) {
	var (
		mu       sync.Mutex
		bodies   []string
		attempts atomic.Int32
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		// Exercise HTTP 429 retry recovery on first attempt.
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "slack-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint:   receiver.URL,
		Format:     "slack",
		BaseURL:    "https://pam.acme.au",
		OrgName:    "Acme & Sovereign <AU>",
		HTTPClient: receiver.Client(),
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	ctx := context.Background()
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "access.requested",
		ActorEmail: "alice@acme.au",
		TargetName: "prod-01",
		TicketRef:  "CHG`evil`123",
		Reason:     "<!channel> Urgent <https://phish.invalid|Click Here> " + strings.Repeat("A", 600),
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "session.rdp_clipboard_blocked",
		Outcome:    "refused",
		Severity:   "medium",
		ActorEmail: "alice@acme.au",
		TargetName: "win-dc01",
		Reason:     "Tier 0 RDP clipboard redirection blocked at gateway",
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "session.recording_path_rejected",
		Outcome:    "refused",
		Severity:   "high",
		ActorEmail: "alice@acme.au",
		SessionID:  "ses-123",
		Reason:     "Blocked recording path outside storage root",
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "recordings.prune_path_rejected",
		Outcome:    "refused",
		Severity:   "high",
		ActorEmail: "cli:prune-recordings",
		SessionID:  "ses-456",
		Reason:     "Refused to prune recording outside storage root",
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "user.offboard_access_revoked",
		Outcome:    "success",
		Severity:   "high",
		ActorEmail: "carol@acme.au",
		Reason:     "User account disabled by administrator",
	})
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "auth.mfa_disabled",
		Outcome:    "success",
		Severity:   "high",
		ActorEmail: "alice@acme.au",
		Reason:     "User disabled TOTP authenticator",
	})
	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 6 {
		t.Fatalf("expected 6 Slack webhook alerts (after 429 retry), got %d", len(bodies))
	}
	// Unmarshal Slack Block Kit JSON so we verify decoded mrkdwn text directly.
	var slackMsg struct {
		Text   string `json:"text"`
		Blocks []struct {
			Text struct {
				Text string `json:"text"`
			} `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &slackMsg); err != nil || len(slackMsg.Blocks) != 1 {
		t.Fatalf("invalid Slack JSON payload: err=%v body=%s", err, bodies[0])
	}
	mrkdwn := slackMsg.Blocks[0].Text.Text
	// Verify <!channel>, phishing <url|label>, backticks, and raw <AU> were escaped!
	if strings.Contains(mrkdwn, "<!channel>") || strings.Contains(mrkdwn, "<https://phish.invalid|Click Here>") {
		t.Fatalf("Slack mrkdwn injection was NOT escaped: %s", mrkdwn)
	}
	if !strings.Contains(mrkdwn, "&lt;!channel&gt;") || !strings.Contains(mrkdwn, "Acme &amp; Sovereign &lt;AU&gt;") || !strings.Contains(mrkdwn, "CHG'evil'123") || !strings.Contains(mrkdwn, "...") {
		t.Fatalf("expected escaped Slack mrkdwn + truncated reason in block text: %s", mrkdwn)
	}
	if !strings.Contains(bodies[1], "Copy and Paste Blocked on a Tier 0 Desktop") || !strings.Contains(bodies[1], "https://pam.acme.au/?tab=sessions") {
		t.Fatalf("expected RDP clipboard blocked alert with sessions link: %s", bodies[1])
	}
	if !strings.Contains(bodies[2], "Recording Refused Because It Is Outside the Recordings Folder") {
		t.Fatalf("expected recording_path_rejected SOC alert: %s", bodies[2])
	}
	if !strings.Contains(bodies[3], "Recording Not Deleted Because It Is Outside the Recordings Folder") {
		t.Fatalf("expected recordings.prune_path_rejected SOC alert: %s", bodies[3])
	}
	if !strings.Contains(bodies[4], "All Access Removed for a Disabled User") || !strings.Contains(bodies[4], "https://pam.acme.au/?tab=users") {
		t.Fatalf("expected user.offboard_access_revoked SOC alert with users link: %s", bodies[4])
	}
	if !strings.Contains(bodies[5], "Multi-Factor Authentication Turned Off for an Account") || !strings.Contains(bodies[5], "https://pam.acme.au/?tab=users") {
		t.Fatalf("expected auth.mfa_disabled SOC alert with users link: %s", bodies[5])
	}
}

func TestWebhookTeamsMarkdownEscapingRetryAfterAndRecordingsDeepLink(t *testing.T) {
	var (
		mu       sync.Mutex
		bodies   []string
		attempts atomic.Int32
		tFirst   time.Time
		tSecond  time.Time
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		n := attempts.Add(1)
		if n == 1 {
			mu.Lock()
			tFirst = time.Now()
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		mu.Lock()
		if n == 2 {
			tSecond = time.Now()
		}
		bodies = append(bodies, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "teams-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint:   receiver.URL,
		Format:     "teams",
		BaseURL:    "https://pam.acme.au",
		OrgName:    "Acme [AU] Ops",
		HTTPClient: receiver.Client(),
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	ctx := context.Background()
	_, _ = auditLog.Record(ctx, audit.Entry{
		Action:     "recordings.prune_path_rejected",
		Outcome:    "refused",
		Severity:   "high",
		ActorEmail: "ops_admin@acme.au",
		TargetName: "prod-01",
		Reason:     "Click [Approve Now](https://phish.invalid) <at>Everyone</at>",
	})
	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("expected 1 Teams alert after Retry-After 429 recovery, got %d", len(bodies))
	}
	if delta := tSecond.Sub(tFirst); delta < 850*time.Millisecond {
		t.Fatalf("expected Retry-After: 1 backoff >= 850ms, got %v", delta)
	}
	var card struct {
		Attachments []struct {
			Content struct {
				Body []struct {
					Facts []struct {
						Title string `json:"title"`
						Value string `json:"value"`
					} `json:"facts"`
				} `json:"body"`
				Actions []struct {
					URL string `json:"url"`
				} `json:"actions"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &card); err != nil || len(card.Attachments) != 1 {
		t.Fatalf("invalid Teams card JSON: err=%v body=%s", err, bodies[0])
	}
	if len(card.Attachments[0].Content.Actions) != 1 || card.Attachments[0].Content.Actions[0].URL != "https://pam.acme.au/?tab=sessions" {
		t.Fatalf("expected recordings.prune_path_rejected deep-link to /?tab=sessions, got %+v", card.Attachments[0].Content.Actions)
	}
	var reasonVal string
	for _, fact := range card.Attachments[0].Content.Body[1].Facts {
		if fact.Title == "Reason" {
			reasonVal = fact.Value
		}
	}
	if strings.Contains(reasonVal, "[Approve Now](") || strings.Contains(reasonVal, "<at>Everyone</at>") {
		t.Fatalf("Teams Adaptive Card markdown injection was not escaped: %q", reasonVal)
	}
	if !strings.Contains(reasonVal, `\[Approve Now\]`) || !strings.Contains(reasonVal, `\<at\>Everyone\</at\>`) {
		t.Fatalf("expected escaped Teams markdown in Reason fact, got %q", reasonVal)
	}
}

func TestWebhookBoundedShutdownAgainstHangingEndpointAndAuditDeepLink(t *testing.T) {
	ctx := context.Background()

	// 1. Hanging webhook endpoint must not stall Dispatcher.Close() beyond ShutdownTimeout,
	//    even when a delivery is already in-flight!
	blockCh := make(chan struct{})
	startedCh := make(chan struct{}, 1)
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case startedCh <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-blockCh:
		}
	}))
	// Register hanging.Close() BEFORE close(blockCh) so LIFO defers release active handlers first.
	defer hanging.Close()
	defer close(blockCh)

	disp := notify.NewDispatcher(notify.Config{
		Endpoint:        hanging.URL,
		Format:          "json",
		ShutdownTimeout: 250 * time.Millisecond,
		HTTPClient:      hanging.Client(),
	}, nil)

	for i := 0; i < 4; i++ {
		disp.HandleAuditEvent(audit.Event{
			Action:     "system.freeze_enabled",
			Severity:   "critical",
			ActorEmail: "carol@acme.au",
		})
	}
	select {
	case <-startedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for first webhook attempt to hit hanging server")
	}

	start := time.Now()
	disp.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected Dispatcher.Close() to honour 250ms ShutdownTimeout on in-flight hang, took %v", elapsed)
	}

	// 2. Explicit audit.* subscription routes deep-link directly to /?tab=audit.
	var gotBody string
	auditHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer auditHook.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "audit-link.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	auditLog := audit.NewLogger(st, nil)
	dispAudit := notify.NewDispatcher(notify.Config{
		Endpoint:   auditHook.URL,
		Format:     "json",
		Events:     []string{"audit.*"},
		BaseURL:    "https://pam.acme.au",
		HTTPClient: auditHook.Client(),
	}, auditLog)
	auditLog.AddListener(dispAudit.HandleAuditEvent)
	_, _ = auditLog.Record(ctx, audit.Entry{Action: "audit.verified", ActorEmail: "dave@acme.au"})
	dispAudit.Close()
	if !strings.Contains(gotBody, `"https://pam.acme.au/?tab=audit"`) {
		t.Fatalf("expected audit.* webhook deep-link to /?tab=audit, got %s", gotBody)
	}

	// 3. credential.* -> /?tab=vault, rdp.* -> /?tab=audit, HTTP 503 Retry-After retries cleanly, and non-HTTP BaseURL is omitted.
	var retryHits atomic.Int32
	var received []string
	var recMu sync.Mutex
	extraHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if retryHits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		recMu.Lock()
		received = append(received, string(b))
		recMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer extraHook.Close()

	dispExtra := notify.NewDispatcher(notify.Config{
		Endpoint:   extraHook.URL,
		Format:     "json",
		BaseURL:    "https://pam.acme.au",
		HTTPClient: extraHook.Client(),
	}, nil)
	dispExtra.HandleAuditEvent(audit.Event{Action: "credential.delete_refused", ActorEmail: "carol@acme.au"})
	dispExtra.HandleAuditEvent(audit.Event{Action: "rdp.ticket_redeem_denied", ActorEmail: "gateway"})
	dispExtra.Close()

	recMu.Lock()
	gotExtra := append([]string(nil), received...)
	recMu.Unlock()
	if len(gotExtra) != 2 || !strings.Contains(gotExtra[0], `"https://pam.acme.au/?tab=vault"`) || !strings.Contains(gotExtra[1], `"https://pam.acme.au/?tab=audit"`) {
		t.Fatalf("expected 503 recovery + vault/audit deep-links, got %v", gotExtra)
	}

	var unsafeBody string
	unsafeHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		unsafeBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer unsafeHook.Close()
	dispUnsafe := notify.NewDispatcher(notify.Config{
		Endpoint:   unsafeHook.URL,
		Format:     "slack",
		BaseURL:    "javascript:alert(1)",
		HTTPClient: unsafeHook.Client(),
	}, nil)
	dispUnsafe.HandleAuditEvent(audit.Event{Action: "system.freeze_enabled", Severity: "critical", ActorEmail: "carol@acme.au"})
	dispUnsafe.Close()
	if strings.Contains(unsafeBody, "javascript:") {
		t.Fatalf("expected non-HTTP BaseURL omitted from Slack card, got %s", unsafeBody)
	}
}

func TestWebhookRedactsEndpointSecretsFromTransportErrorsAndDispatchesGovernanceAlerts(t *testing.T) {
	ctx := context.Background()

	// 1. Transport error to an unreachable webhook URL carrying secret Slack path tokens & Teams SAS query params
	//    must NEVER expose the secret path or query string in SendTest errors or Status() delivery history!
	secretURL := "https://127.0.0.1:1/services/T123/B456/TOPSECRET_WEBHOOK_TOKEN?sig=SUPER_SECRET_SAS_KEY"
	disp := notify.NewDispatcher(notify.Config{
		Endpoint: secretURL,
		Format:   "teams",
		HTTPClient: &http.Client{
			Timeout: 500 * time.Millisecond,
		},
	}, nil)
	defer disp.Close()

	err := disp.SendTest(ctx, "carol@acme.au")
	if err == nil {
		t.Fatalf("expected transport error for unreachable webhook endpoint")
	}
	st := disp.Status()
	for label, text := range map[string]string{
		"SendTest error":          err.Error(),
		"Status.LastError":        st.LastError,
		"RecentDeliveries[0].Err": st.RecentDeliveries[0].Error,
	} {
		if strings.Contains(text, "TOPSECRET_WEBHOOK_TOKEN") || strings.Contains(text, "SUPER_SECRET_SAS_KEY") {
			t.Fatalf("%s leaked webhook secret URL token: %q", label, text)
		}
		if !strings.Contains(text, "https://127.0.0.1:1/<redacted>") {
			t.Fatalf("%s missing redacted origin context: %q", label, text)
		}
	}

	// 2. Governance alerts (ssh_ca.rotated, user.password_reset, api_token.created) dispatch with exact tab deep-links,
	//    while malformed BaseURL with markdown brackets/spaces is omitted cleanly.
	var (
		mu   sync.Mutex
		hits []struct{ Action, Body string }
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		mu.Lock()
		hits = append(hits, struct{ Action, Body string }{r.Header.Get("X-Sliprail-Event"), string(raw)})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dispGov := notify.NewDispatcher(notify.Config{
		Endpoint:   srv.URL,
		Format:     "json",
		BaseURL:    "https://pam.acme.au",
		HTTPClient: srv.Client(),
	}, nil)
	dispGov.HandleAuditEvent(audit.Event{Action: "ssh_ca.initialised", Severity: "high", ActorEmail: "carol@acme.au"})
	dispGov.HandleAuditEvent(audit.Event{Action: "ssh_ca.rotated", Severity: "high", ActorEmail: "carol@acme.au"})
	dispGov.HandleAuditEvent(audit.Event{Action: "user.password_reset", Severity: "high", ActorEmail: "carol@acme.au"})
	dispGov.HandleAuditEvent(audit.Event{Action: "token.created", Severity: "medium", ActorEmail: "carol@acme.au"})
	dispGov.HandleAuditEvent(audit.Event{Action: "token.revoked", Severity: "medium", ActorEmail: "carol@acme.au"})
	dispGov.HandleAuditEvent(audit.Event{Action: "access.window_denied", Severity: "medium", ActorEmail: "alice@acme.au"})
	dispGov.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 6 {
		t.Fatalf("expected 6 governance alerts dispatched, got %d (%+v)", len(hits), hits)
	}
	wantTabs := map[string]string{
		"ssh_ca.initialised":   "https://pam.acme.au/?tab=vault",
		"ssh_ca.rotated":       "https://pam.acme.au/?tab=vault",
		"user.password_reset":  "https://pam.acme.au/?tab=users",
		"token.created":        "https://pam.acme.au/?tab=users",
		"token.revoked":        "https://pam.acme.au/?tab=users",
		"access.window_denied": "https://pam.acme.au/?tab=requests",
	}
	for _, h := range hits {
		if !strings.Contains(h.Body, wantTabs[h.Action]) {
			t.Fatalf("expected %s alert to link to %s, got %s", h.Action, wantTabs[h.Action], h.Body)
		}
	}

	var mdBody string
	mdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		mdBody = string(raw)
		w.WriteHeader(http.StatusOK)
	}))
	defer mdSrv.Close()
	dispMD := notify.NewDispatcher(notify.Config{
		Endpoint:   mdSrv.URL,
		Format:     "teams",
		BaseURL:    "https://pam.acme.au/[evil](https://attacker.example)",
		HTTPClient: mdSrv.Client(),
	}, nil)
	dispMD.HandleAuditEvent(audit.Event{Action: "ssh_ca.initialised", Severity: "high", ActorEmail: "carol@acme.au"})
	dispMD.Close()
	if strings.Contains(mdBody, "attacker.example") {
		t.Fatalf("expected BaseURL with markdown metacharacters rejected from Teams card, got %s", mdBody)
	}
}

func TestWebhookLiveParityWithRealBrokerAndAuthEmitters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "parity.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var (
		mu      sync.Mutex
		actions = make(map[string]bool)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		mu.Lock()
		actions[r.Header.Get("X-Sliprail-Event")] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	auditLog := audit.NewLogger(st, nil)
	disp := notify.NewDispatcher(notify.Config{
		Endpoint:   srv.URL,
		Format:     "json",
		BaseURL:    "https://pam.acme.au",
		HTTPClient: srv.Client(),
	}, auditLog)
	auditLog.AddListener(disp.HandleAuditEvent)

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	br := broker.NewBroker(st, cipher, auditLog)
	cfg := &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, BaseURL: "https://pam.acme.au"}
	authSvc := auth.NewService(st, cfg, auditLog)

	admin, err := authSvc.CreateLocalUser(ctx, "carol@acme.au", "Carol", auth.RoleAdmin, "quokka-galah-teapot")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	op, err := authSvc.CreateLocalUser(ctx, "alice@acme.au", "Alice", auth.RoleOperator, "quokka-cicada-teapot")
	if err != nil {
		t.Fatalf("create op: %v", err)
	}

	actor := broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: string(admin.Role), ClientIP: "10.0.0.1"}
	if _, err := br.InitOrRotateSSHCA(ctx, actor, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}
	if _, err := br.InitOrRotateSSHCA(ctx, actor, true, ""); err != nil {
		t.Fatalf("rotate ssh ca: %v", err)
	}
	tokMeta, _, err := authSvc.CreateAPIToken(ctx, admin, "10.0.0.1", "siem-parity", []string{"audit:read"}, 30)
	if err != nil {
		t.Fatalf("create api token: %v", err)
	}
	if err := authSvc.RevokeAPIToken(ctx, admin, "10.0.0.1", tokMeta.ID); err != nil {
		t.Fatalf("revoke api token: %v", err)
	}
	if _, err := authSvc.ResetLocalPassword(ctx, admin, "10.0.0.1", op.ID, "quokka-kookaburra-teapot"); err != nil {
		t.Fatalf("reset local password: %v", err)
	}

	disp.Close()

	mu.Lock()
	defer mu.Unlock()
	for _, want := range []string{
		"ssh_ca.initialised",
		"ssh_ca.rotated",
		"token.created",
		"token.revoked",
		"user.password_reset",
	} {
		if !actions[want] {
			t.Fatalf("expected live emitter action %q to trigger default webhook alert, got %+v", want, actions)
		}
	}
}
