package compliance_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func findControl(t *testing.T, pack compliance.EvidencePack, id string) compliance.ControlAssessment {
	t.Helper()
	for _, c := range slices.Concat(pack.Requirements, pack.RelatedControls) {
		if c.ControlID == id {
			return c
		}
	}
	t.Fatalf("evidence pack has no %s assessment", id)
	return compliance.ControlAssessment{}
}

func TestComplianceEvidencePackAndHTMLRendering(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "comp.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		OrgName:           "Acme IT Sovereign Test <Pty Ltd>",
		DataResidency:     "Australia (Sydney)",
		RecordingsDir:     filepath.Join(tmpDir, "recordings"),
		AuthMode:          config.AuthModeOIDC,
		DemoMode:          false,
		AllowSelfApproval: false,
		SessionTTL:        time.Hour,
		SSHIdleTimeout:    15 * time.Minute,
		SSHStrictHostKey:  true,
		SessionBanner:     config.DefaultSessionBanner,
		TicketPattern:     `^(CHG|INC)-[0-9]{4}-[0-9]{4}$`,
		VaultKey:          key,

		AccessInactivityDays:   45,
		AccessRevalidationDays: 365,
	}

	auditLog := audit.NewLogger(st, key)
	authSvc := auth.NewService(st, cfg, auditLog)
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "Str0ngPass!2026")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	op, err := authSvc.CreateLocalUser(ctx, "op@acme.au", "Operator", auth.RoleOperator, "Str0ngPass!2026")
	if err != nil {
		t.Fatalf("create op: %v", err)
	}
	app, err := authSvc.CreateLocalUser(ctx, "approver@acme.au", "Approver", auth.RoleApprover, "Str0ngPass!2026")
	if err != nil {
		t.Fatalf("create approver: %v", err)
	}

	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)

	cred, err := br.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}, broker.CreateInput{
		Name:        "keyring-prod-key",
		Provider:    broker.ProviderKeyring,
		Kind:        broker.KindSSHPrivateKey,
		Username:    "opsadmin",
		ExternalRef: "https://kv-acme.vault.azure.net/secrets/prod-bastion",
	})
	if err != nil {
		t.Fatalf("create credential: %v", err)
	}

	idle5 := 5
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-tier0-bastion",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "bastion.syd.blaktail",
		Port:               22,
		Environment:        pam.EnvProduction,
		EAMTier:            0,
		NetworkPath:        pam.NetworkPathBlakTail,
		CredentialID:       cred.ID,
		HostKeyFingerprint: "SHA256:testpinnedfingerprint1234567890",
		IdleTimeoutMinutes: &idle5,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	req, err := pamSvc.CreateRequest(ctx, op, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 20,
		Reason:          "Scheduled kernel patching",
		TicketRef:       "CHG-2026-1001",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	req, err = pamSvc.ApproveRequest(ctx, app, "10.0.0.6", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}

	// Create a real sealed recording file so SHA-256 verification succeeds.
	rec, err := sshproxy.NewRecorder(cfg.RecordingsDir, "ses-comp-1", "Compliance test", 80, 24)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	_ = rec.WriteOutput([]byte("whoami\r\nopsadmin\r\n"))
	recPath, recSHA, recBytes, err := rec.Close()
	if err != nil {
		t.Fatalf("close recorder: %v", err)
	}

	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:              "ses-comp-1",
		GrantID:         req.ID,
		TargetID:        tgt.ID,
		TargetName:      tgt.Name,
		Protocol:        pam.ProtocolSSH,
		UserID:          op.ID,
		UserEmail:       op.Email,
		Status:          pam.SessionEnded,
		RecordingPath:   recPath,
		RecordingSHA256: recSHA,
		RecordingBytes:  recBytes,
		CommandCount:    2,
		StartedAt:       store.FormatTime(store.NowUTC()),
		EndedAt:         store.FormatTime(store.NowUTC()),
		ExpiresAt:       req.ExpiresAt,
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, err := br.RevokeSSHCertSerial(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}, 1, "k1", "Test KRL"); err != nil {
		t.Fatalf("revoke ssh cert serial: %v", err)
	}

	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)
	if alone, err := compSvc.Generate(ctx, 30); err != nil || *alone.MaturityLevel != 1 || findControl(t, alone, "ISM-1509").Status != compliance.StatusPartial {
		t.Fatalf("events that stay on this server are not centrally logged: %v, %v", alone.Result, err)
	}
	// A SIEM collects the audit log with an API token.
	now := store.NowUTC()
	if _, err := st.DB().Exec(`INSERT INTO api_tokens (id, name, prefix, token_hash, scopes, created_by_id, created_by_email, created_at, expires_at, last_used_at) VALUES ('siem', 'siem', 'x', 'x', 'compliance:read,audit:read', ?, ?, ?, ?, ?)`,
		admin.ID, admin.Email, store.FormatTime(now), store.FormatTime(now.Add(time.Hour)), store.FormatTime(now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	pack, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate compliance pack: %v", err)
	}

	if !pack.AuditIntegrity.Valid {
		t.Fatalf("expected valid audit chain in compliance pack")
	}
	if pack.Summary.Tier0Targets != 1 || pack.Summary.KeyringCredentials != 1 || pack.Summary.VerifiedRecordings != 1 {
		t.Fatalf("unexpected compliance summary metrics: %+v", pack.Summary)
	}
	if pack.Summary.SSHTargetsTotal != 1 || pack.Summary.SSHTargetsPinned != 1 || !pack.Summary.SSHStrictHostKey ||
		pack.Summary.TargetsWithIdleOverride != 1 || !pack.Summary.TicketPolicyConfigured || pack.Summary.SSHCARevokedCerts != 1 {
		t.Fatalf("unexpected enriched hardening metrics: %+v", pack.Summary)
	}
	if !pack.Summary.SessionBannerEnabled {
		t.Fatalf("expected session_banner_enabled=true when DefaultSessionBanner configured")
	}
	if banner := findControl(t, pack, "ISM-0408"); banner.Status != compliance.StatusMet {
		t.Fatalf("expected the logon banner control met when enabled, got %+v", banner)
	}
	if *pack.MaturityLevel != 3 {
		t.Fatalf("expected requirements met to Maturity Level 3 in hardened OIDC mode, got ML%d (%s) gaps=%v", *pack.MaturityLevel, pack.ResultSummary, pack.Gaps)
	}
	for _, ctrl := range pack.Requirements {
		if ctrl.Status != compliance.StatusMet && ctrl.Status != compliance.StatusExternal {
			t.Fatalf("expected every assessable Essential Eight requirement met, got %s=%s (%s)", ctrl.ControlID, ctrl.Status, ctrl.Recommendation)
		}
	}

	// Unreviewed break-glass emergency invocation must downgrade ML3 to ML2 until reviewed!
	bgReq, err := pamSvc.InvokeBreakGlass(ctx, op, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		Reason:          "Emergency outage affecting Sydney DNS resolver cluster",
		TicketRef:       "INC-2026-7700",
	})
	if err != nil {
		t.Fatalf("invoke break-glass: %v", err)
	}
	_ = pamSvc.RecordCommand(ctx, "ses-comp-1", 1, 1.2, "cat /etc/shadow", false, true, "Direct access to local password hashes")

	packPendingBG, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate compliance pack with unreviewed break-glass: %v", err)
	}
	if *packPendingBG.MaturityLevel != 2 || packPendingBG.Summary.BreakGlassUnreviewed != 1 || len(packPendingBG.FlaggedCommands) != 1 {
		t.Fatalf("expected ML2 with 1 unreviewed break-glass and 1 flagged command, got ML%d unrev=%d flagged=%d",
			*packPendingBG.MaturityLevel, packPendingBG.Summary.BreakGlassUnreviewed, len(packPendingBG.FlaggedCommands))
	}

	// Independent approver completes post-hoc review -> restores ML3!
	if _, err := pamSvc.ReviewBreakGlass(ctx, app, "10.0.0.6", bgReq.ID, "Verified incident INC-2026-7700 and reviewed logs"); err != nil {
		t.Fatalf("review break-glass: %v", err)
	}
	packAfterReview, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate compliance pack after review: %v", err)
	}
	if *packAfterReview.MaturityLevel != 3 || packAfterReview.Summary.BreakGlassUnreviewed != 0 {
		t.Fatalf("expected ML3 restored after post-hoc review, got ML%d unrev=%d", *packAfterReview.MaturityLevel, packAfterReview.Summary.BreakGlassUnreviewed)
	}

	var htmlBuf bytes.Buffer
	if err := compliance.RenderHTML(&htmlBuf, packAfterReview); err != nil {
		t.Fatalf("render HTML report: %v", err)
	}
	html := htmlBuf.String()
	if !strings.Contains(html, "Privileged access evidence") ||
		!strings.Contains(html, "Met up to Maturity Level 3") ||
		!strings.Contains(html, "Requirements that need evidence from elsewhere") ||
		!strings.Contains(html, "Requests for privileged access to systems and their resources are validated when first requested.") ||
		!strings.Contains(html, "<h2>Other settings</h2>") ||
		!strings.Contains(html, "Emergency access") ||
		!strings.Contains(html, "Commands that raised an alert") ||
		!strings.Contains(html, "Sign-off") ||
		!strings.Contains(html, "sliprail verify-bundle") {
		t.Fatalf("HTML report missing expected upgraded compliance sections")
	}
	// Ensure HTML escaping prevented XSS on OrgName.
	if strings.Contains(html, "<Pty Ltd>") || !strings.Contains(html, "&lt;Pty Ltd&gt;") {
		t.Fatalf("expected HTML escaping on organisation name")
	}
	// Ensure zero em dashes in rendered human-facing copy.
	if strings.Contains(html, "\u2014") {
		t.Fatalf("found forbidden em dash in compliance HTML report")
	}

	// Register a zero-static-secret Ephemeral SSH User CA target (CredentialID="") and ensure ML3 stays intact!
	useCA := true
	if _, err := br.InitOrRotateSSHCA(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}
	if _, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:             "syd-ephemeral-ca-node",
		Protocol:         pam.ProtocolSSH,
		Hostname:         "ca-node.syd.blaktail",
		Port:             22,
		Environment:      pam.EnvProduction,
		EAMTier:          0,
		NetworkPath:      pam.NetworkPathBlakTail,
		UseSSHCA:         &useCA,
		SSHCertPrincipal: "opsadmin",
	}); err != nil {
		t.Fatalf("create ssh ca target: %v", err)
	}
	packWithCA, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate pack with ssh ca target: %v", err)
	}
	if *packWithCA.MaturityLevel != 3 || !packWithCA.Summary.SSHCAInitialised || packWithCA.Summary.TargetsWithSSHCA != 1 || packWithCA.Summary.TargetsWithVaultedCreds != 2 {
		t.Fatalf("expected SSH CA target credited for ML3 without static credential, got ML%d summary=%+v", *packWithCA.MaturityLevel, packWithCA.Summary)
	}

	// Verify formula-safe Controls CSV export neutralises leading formula characters.
	packCSV := packWithCA
	packCSV.Organisation = "=CMD|' /C calc'!A0"
	var csvBuf bytes.Buffer
	if err := compliance.RenderControlsCSV(&csvBuf, packCSV); err != nil {
		t.Fatalf("render controls CSV: %v", err)
	}
	rows, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatalf("parse controls CSV: %v", err)
	}
	wantRows := 1 + len(packCSV.Requirements) + len(packCSV.RelatedControls)
	if len(rows) != wantRows {
		t.Fatalf("expected %d CSV rows (header + controls), got %d", wantRows, len(rows))
	}
	if !strings.HasPrefix(rows[1][0], "'=CMD") {
		t.Fatalf("expected OWASP formula-injection neutralisation on organisation column, got %q", rows[1][0])
	}
	if rows[1][3] != "ML3" || rows[1][5] != "ISM-1507" {
		t.Fatalf("unexpected controls CSV row content: %+v", rows[1])
	}

	// Verify ML3 gap aggregation reports ALL concurrent issues (never hides unreviewed break-glass behind recording corruption).
	if _, err := pamSvc.InvokeBreakGlass(ctx, op, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		Reason:          "Second emergency incident during tampered recording check",
		TicketRef:       "INC-2026-7701",
	}); err != nil {
		t.Fatalf("invoke second break-glass: %v", err)
	}
	if err := os.WriteFile(recPath, []byte("corrupted-recording-bytes"), 0o600); err != nil {
		t.Fatalf("corrupt recording file: %v", err)
	}
	packMultiGap, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate multi-gap compliance pack: %v", err)
	}
	if got := findControl(t, packMultiGap, "ISM-1815"); got.Status != compliance.StatusAttention || *packMultiGap.MaturityLevel != 1 {
		t.Fatalf("expected a corrupted recording to fail log protection at ML2, got %s and ML%d", got.Status, *packMultiGap.MaturityLevel)
	}
	joinedGaps := strings.Join(packMultiGap.Gaps, " | ")
	if !strings.Contains(joinedGaps, "changed after the session") || !strings.Contains(joinedGaps, "nobody has reviewed yet") {
		t.Fatalf("expected BOTH corrupted recording AND unreviewed break-glass gaps reported together, got %q", joinedGaps)
	}

	// Verify HTTP compliance export sets strict Cache-Control/Pragma/nosniff across json, html, and csv.
	srv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, compSvc.RegisterRoutes)
	_, adminTok, _, err := authSvc.UpsertOIDCUser(ctx, auth.OIDCIdentity{
		Subject:     "entra-sub-admin-comp",
		TenantID:    "tenant-syd",
		Email:       admin.Email,
		DisplayName: admin.DisplayName,
		Role:        auth.RoleAdmin,
	}, "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("issue OIDC session for compliance export header check: %v", err)
	}
	adminCk := &http.Cookie{Name: auth.SessionCookieName, Value: adminTok}
	for _, format := range []string{"json", "html", "csv"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?days=30&format="+format, nil)
		req.AddCookie(adminCk)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("compliance export format=%s failed: %d %s", format, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("compliance export format=%s missing strict security headers: %+v", format, rec.Header())
		}
	}
}

func TestGenerateComplianceReportScansBeyond200RequestsAndSessions(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "comp-scale.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		OrgName:          "Acme Scale Test",
		DataResidency:    "Australia (Sydney)",
		AuthMode:         config.AuthModeOIDC,
		RecordingsDir:    filepath.Join(tmpDir, "recordings"),
		SSHStrictHostKey: true,
		SSHIdleTimeout:   15 * time.Minute,
	}
	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	br := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)

	admin, err := authSvc.CreateLocalUser(ctx, "admin@scale.au", "Admin", auth.RoleAdmin, "quokka-echidna-teapot")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	op, err := authSvc.CreateLocalUser(ctx, "op@scale.au", "Operator", auth.RoleOperator, "quokka-boomgate-teapot")
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	reqApp := true
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-scale-01",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "10.20.99.1",
		Port:               22,
		Environment:        pam.EnvProduction,
		EAMTier:            0,
		HostKeyFingerprint: "SHA256:scalePinnedHostKey01234567890",
		RequireApproval:    &reqApp,
		ApprovalsRequired:  2,
		MaxDurationMinutes: 60,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	// Insert 1 older unreviewed break-glass request followed by 205 newer standard requests
	// so the unreviewed break-glass row sits past row #200 in created_at DESC order.
	baseTime := store.NowUTC().Add(-2 * time.Hour)
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	oldBGTime := store.FormatTime(baseTime)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO access_requests (
			id, target_id, requester_id, requester_email, duration_minutes, reason, ticket_ref,
			status, approvals_required, approvals_count, is_break_glass,
			break_glass_reviewed_at, break_glass_reviewed_by, break_glass_review_note,
			reviewer_id, reviewer_email, review_note,
			created_at, starts_at, reviewed_at, approved_at, expires_at, revoked_at
		) VALUES (?, ?, ?, ?, 15, 'Emergency Tier-0 recovery', 'INC-999',
			'expired', 1, 1, 1,
			'', '', '',
			'', '', '',
			?, '', ?, ?, ?, '')`,
		"req-bg-old", target.ID, op.ID, op.Email,
		oldBGTime, oldBGTime, oldBGTime, store.FormatTime(baseTime.Add(15*time.Minute)),
	); err != nil {
		_ = tx.Rollback()
		t.Fatalf("insert older unreviewed break-glass request: %v", err)
	}

	const newerCount = 205
	for i := 1; i <= newerCount; i++ {
		ts := store.FormatTime(baseTime.Add(time.Duration(i) * time.Second))
		reqID := fmt.Sprintf("req-scale-%03d", i)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO access_requests (
				id, target_id, requester_id, requester_email, duration_minutes, reason, ticket_ref,
				status, approvals_required, approvals_count, is_break_glass,
				break_glass_reviewed_at, break_glass_reviewed_by, break_glass_review_note,
				reviewer_id, reviewer_email, review_note,
				created_at, starts_at, reviewed_at, approved_at, expires_at, revoked_at
			) VALUES (?, ?, ?, ?, 30, 'Routine maintenance', 'CHG-100',
				'expired', 2, 2, 0,
				'', '', '',
				?, ?, 'Approved',
				?, '', ?, ?, ?, '')`,
			reqID, target.ID, op.ID, op.Email,
			admin.ID, admin.Email,
			ts, ts, ts, store.FormatTime(baseTime.Add(time.Duration(i)*time.Second+30*time.Minute)),
		); err != nil {
			_ = tx.Rollback()
			t.Fatalf("insert standard request %d: %v", i, err)
		}

		sesID := fmt.Sprintf("ses-scale-%03d", i)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO pam_sessions (
				id, grant_id, target_id, target_name, protocol, user_id, user_email,
				client_ip, status, host_key_fingerprint, recording_path, recording_sha256,
				recording_bytes, command_count, flagged_command_count, started_at, ended_at, expires_at,
				terminated_by, termination_reason
			) VALUES (?, ?, ?, ?, 'ssh', ?, ?,
				'10.0.0.5', 'ended', ?, '', '',
				0, 1, 0, ?, ?, ?, '', '')`,
			sesID, reqID, target.ID, target.Name, op.ID, op.Email,
			target.HostKeyFingerprint, ts, ts, ts,
		); err != nil {
			_ = tx.Rollback()
			t.Fatalf("insert session %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit bulk rows: %v", err)
	}

	pack, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate compliance pack: %v", err)
	}
	if pack.Summary.RequestsInWindow != newerCount+1 {
		t.Fatalf("expected all %d requests in window (not truncated at 200), got %d", newerCount+1, pack.Summary.RequestsInWindow)
	}
	if pack.Summary.BreakGlassRequests != 1 || pack.Summary.BreakGlassUnreviewed != 1 {
		t.Fatalf("expected older unreviewed break-glass past row #200 to be detected, got total=%d unreviewed=%d",
			pack.Summary.BreakGlassRequests, pack.Summary.BreakGlassUnreviewed)
	}
	if pack.Summary.SessionsInWindow != newerCount {
		t.Fatalf("expected all %d sessions in window (not truncated at 200), got %d", newerCount, pack.Summary.SessionsInWindow)
	}
	if got := findControl(t, pack, "ISM-1649"); got.Status != compliance.StatusPartial || *pack.MaturityLevel >= 3 {
		t.Fatalf("expected unreviewed break-glass beyond row #200 to lower ISM-1649, got status=%s level=%d", got.Status, *pack.MaturityLevel)
	}
	if !strings.Contains(strings.Join(pack.Gaps, " | "), "nobody has reviewed yet") {
		t.Fatalf("expected unreviewed break-glass gap beyond row #200, got gaps=%v", pack.Gaps)
	}

	// Verify rolling analytics also covers every request & session beyond 200 rows.
	analytics, err := pamSvc.ComputeAnalytics(ctx, admin, 30)
	if err != nil {
		t.Fatalf("compute analytics: %v", err)
	}
	if analytics.RequestsInWindow != newerCount+1 {
		t.Fatalf("expected analytics RequestsInWindow=%d, got %d", newerCount+1, analytics.RequestsInWindow)
	}
	if analytics.SessionsInWindow != newerCount {
		t.Fatalf("expected analytics SessionsInWindow=%d, got %d", newerCount, analytics.SessionsInWindow)
	}
	if analytics.BreakGlassCount != 1 {
		t.Fatalf("expected analytics BreakGlassCount=1, got %d", analytics.BreakGlassCount)
	}
}

func TestComplianceRefusesSymlinkRecordingsDirAndEscapesHTMLReport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	realRecDir := filepath.Join(dir, "real-recordings")
	if err := os.MkdirAll(realRecDir, 0o700); err != nil {
		t.Fatalf("mkdir realRecDir: %v", err)
	}
	symlinkRecDir := filepath.Join(dir, "recordings-link")
	if err := os.Symlink(realRecDir, symlinkRecDir); err != nil {
		t.Fatalf("symlink recordings dir: %v", err)
	}

	st, err := store.Open(filepath.Join(dir, "symrec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		OrgName:       `Acme <img src=x onerror=alert(1)>`,
		DataResidency: "Australia (Sydney)",
		AuthMode:      "local",
		RecordingsDir: symlinkRecDir,
		DBPath:        filepath.Join(dir, "symrec.db"),
	}
	vaultKey := make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	cipher, err := vault.NewCipher(vaultKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	br := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, vaultKey)
	authSvc := auth.NewService(st, cfg, auditLog)
	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)

	op, err := authSvc.CreateLocalUser(ctx, "op@acme.au", "Op", auth.RoleOperator, "ValidPassword#123!")
	if err != nil {
		t.Fatalf("create op: %v", err)
	}
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "ValidPassword#123!")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:        "syd-sym-01",
		Protocol:    pam.ProtocolSSH,
		Hostname:    "10.0.0.50",
		Port:        22,
		Environment: pam.EnvProduction,
		EAMTier:     0,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	recFile := filepath.Join(realRecDir, "ses-sym.cast")
	recBytes := []byte("{\"version\":2,\"width\":80,\"height\":24}\n")
	if err := os.WriteFile(recFile, recBytes, 0o600); err != nil {
		t.Fatalf("write rec file: %v", err)
	}
	sum := sha256.Sum256(recBytes)
	ts := store.FormatTime(time.Now().UTC())
	reqRow, err := pamSvc.InvokeBreakGlass(ctx, op, "10.0.0.5", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 10,
		Reason:          `Investigate <script>alert("xss")</script> anomaly`,
		TicketRef:       "INC-2026-9090",
	})
	if err != nil {
		t.Fatalf("invoke break-glass: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, recording_path, recording_sha256, recording_bytes, started_at, ended_at, expires_at)
		VALUES ('ses-sym', ?, ?, ?, 'ssh', ?, ?, 'ended', ?, ?, ?, ?, ?, ?)
	`, reqRow.ID, tgt.ID, tgt.Name, op.ID, op.Email, filepath.Join(symlinkRecDir, "ses-sym.cast"), hex.EncodeToString(sum[:]), len(recBytes), ts, ts, ts); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	_ = pamSvc.RecordCommand(ctx, "ses-sym", 1, 0.5, `echo "<svg/onload=alert(1)>"`, false, true, `Suspicious <b>payload</b>`)

	pack, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate compliance pack: %v", err)
	}
	if pack.Summary.RecordedSessions != 1 || pack.Summary.VerifiedRecordings != 0 {
		t.Fatalf("expected symlinked RecordingsDir to refuse recording verification (verified=0), got recorded=%d verified=%d",
			pack.Summary.RecordedSessions, pack.Summary.VerifiedRecordings)
	}

	var htmlBuf bytes.Buffer
	if err := compliance.RenderHTML(&htmlBuf, pack); err != nil {
		t.Fatalf("render HTML: %v", err)
	}
	rendered := htmlBuf.String()
	if strings.Contains(rendered, "<img src=x") ||
		strings.Contains(rendered, `<script>alert("xss")`) ||
		strings.Contains(rendered, `<svg/onload=alert(1)>`) ||
		strings.Contains(rendered, "onclick=") {
		t.Fatalf("HTML compliance report failed to escape untrusted input or retained inline onclick handler")
	}
}
