package compliance

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// ControlStatus summarises alignment for a compliance control.
type ControlStatus string

const (
	StatusMet       ControlStatus = "met"
	StatusPartial   ControlStatus = "partial"
	StatusAttention ControlStatus = "attention"
	// StatusExternal marks a requirement Sliprail cannot observe, which needs evidence from elsewhere.
	StatusExternal ControlStatus = "external"
)

// ControlAssessment maps one published control to live Sliprail evidence. Title is the control's
// official ISM text, so a reader can check the evidence against the actual requirement.
type ControlAssessment struct {
	ControlID      string        `json:"control_id"`
	Reference      string        `json:"reference,omitempty"` // the organisation's own number for it
	Framework      string        `json:"framework"`
	MaturityLevel  string        `json:"maturity_level,omitempty"`
	Title          string        `json:"title"`
	Status         ControlStatus `json:"status"`
	Evidence       string        `json:"evidence"`
	Recommendation string        `json:"recommendation,omitempty"`

	level int
}

// Metrics aggregates quantitative PAM posture over the reporting window.
type Metrics struct {
	TotalTargets              int   `json:"total_targets"`
	Tier0Targets              int   `json:"tier0_targets"`
	Tier1Targets              int   `json:"tier1_targets"`
	Tier2Targets              int   `json:"tier2_targets"`
	DualApprovalTargets       int   `json:"dual_approval_targets"`
	TargetsRequiringApproval  int   `json:"targets_requiring_approval"`
	TargetsWithVaultedCreds   int   `json:"targets_with_vaulted_creds"`
	TargetsWithSSHCA          int   `json:"targets_with_ssh_ca"`
	TargetsWithAccessWindows  int   `json:"targets_with_access_windows"`
	TargetsWithExclusiveLock  int   `json:"targets_with_exclusive_lock"`
	TargetsWithCIDRAllowlist  int   `json:"targets_with_cidr_allowlist"`
	TargetsWithPrincipalScope int   `json:"targets_with_principal_scope"`
	TargetsWithApprovers      int   `json:"targets_with_approvers"`
	TargetsWithIdleOverride   int   `json:"targets_with_idle_override"`
	SSHTargetsTotal           int   `json:"ssh_targets_total"`
	SSHTargetsPinned          int   `json:"ssh_targets_pinned"`
	SSHStrictHostKey          bool  `json:"ssh_strict_host_key"`
	SSHCAInitialised          bool  `json:"ssh_ca_initialised"`
	SSHCACertsIssued          int64 `json:"ssh_ca_certs_issued"`
	SSHCARevokedCerts         int   `json:"ssh_ca_revoked_certs"`
	TargetsOnBlakTail         int   `json:"targets_on_blaktail"`
	TotalCredentials          int   `json:"total_credentials"`
	LocalVaultCredentials     int   `json:"local_vault_credentials"`
	KeyringCredentials        int   `json:"keyring_credentials"`
	AzureKeyVaultCredentials  int   `json:"azure_key_vault_credentials"`
	StaleCredentials          int   `json:"stale_credentials"`
	CredentialMaxAgeDays      int   `json:"credential_max_age_days"`
	RequestsInWindow          int   `json:"requests_in_window"`
	RequestsApproved          int   `json:"requests_approved"`
	RequestsDenied            int   `json:"requests_denied"`
	RequestsExpired           int   `json:"requests_expired"`
	RequestsRevoked           int   `json:"requests_revoked"`
	// GrantsExpired excludes requests that expired before anyone approved them.
	GrantsExpired            int     `json:"grants_expired"`
	BreakGlassRequests       int     `json:"break_glass_requests"`
	BreakGlassUnreviewed     int     `json:"break_glass_unreviewed"`
	MeanGrantDurationMinutes float64 `json:"mean_grant_duration_minutes"`
	MaxGrantDurationMinutes  int     `json:"max_grant_duration_minutes"`
	SessionsInWindow         int     `json:"sessions_in_window"`
	RecordedSessions         int     `json:"recorded_sessions"`
	VerifiedRecordings       int     `json:"verified_recordings"`
	OpenRecordings           int     `json:"open_recordings"` // still being made, so there is nothing to check yet
	KilledSessions           int     `json:"killed_sessions"`
	ExpiredSessions          int     `json:"expired_sessions"`
	TotalAuditedCommands     int     `json:"total_audited_commands"`
	FlaggedCommands          int     `json:"flagged_commands"`
	RedactedPromptInputs     int     `json:"redacted_prompt_inputs"`
	SSHIdleTimeoutMinutes    int     `json:"ssh_idle_timeout_minutes"`
	SessionBannerEnabled     bool    `json:"session_banner_enabled"`
	TicketPolicyConfigured   bool    `json:"ticket_policy_configured"`
	LockedAccounts           int     `json:"locked_accounts"`
	SIEMSinkConfigured       bool    `json:"siem_sink_configured"`
	SIEMSinkHealthy          bool    `json:"siem_sink_healthy"`
	SIEMSinkRequired         bool    `json:"siem_sink_required"`
	AuditLogCollected        bool    `json:"audit_log_collected"` // with an API token, in the last 24 hours
	AuthMode                 string  `json:"auth_mode"`
	OIDCEnabled              bool    `json:"oidc_enabled"`
	DemoModeActive           bool    `json:"demo_mode_active"`
	SelfApprovalBlocked      bool    `json:"self_approval_blocked"`
	ActiveAutomationTokens   int     `json:"active_automation_tokens"`

	// UnproxiedTargets counts targets reached with signed tickets instead of through a Sliprail gateway.
	UnproxiedTargets            int     `json:"unproxied_targets"`
	RDPTargets                  int     `json:"rdp_targets"`
	AccessInactivityDays        int     `json:"access_inactivity_days"`
	AccessRevalidationDays      int     `json:"access_revalidation_days"`
	AccountsOverdueInactive     int     `json:"accounts_overdue_inactive"`
	AccountsOverdueRevalidation int     `json:"accounts_overdue_revalidation"`
	AccountsSuspended           int     `json:"accounts_suspended"`
	LocalSignInEnabled          bool    `json:"local_sign_in_enabled"`
	LocalAccountsWithoutMFA     int     `json:"local_accounts_without_mfa"`
	OIDCRequiresMFA             bool    `json:"oidc_requires_mfa"`
	SignInHours                 float64 `json:"sign_in_hours"`
	ConsoleIdleMinutes          float64 `json:"console_idle_minutes"`
	AuditHMACEnabled            bool    `json:"audit_hmac_enabled"`
	OldestAuditEventAt          string  `json:"oldest_audit_event_at,omitempty"`
}

// SessionEvidenceRow summarises a recorded session for auditor review.
type SessionEvidenceRow struct {
	SessionID         string `json:"session_id"`
	TargetName        string `json:"target_name"`
	Protocol          string `json:"protocol"`
	UserEmail         string `json:"user_email"`
	Status            string `json:"status"`
	StartedAt         string `json:"started_at"`
	EndedAt           string `json:"ended_at,omitempty"`
	CommandCount      int    `json:"command_count"`
	FlaggedCommands   int    `json:"flagged_commands"`
	RecordingVerified bool   `json:"recording_verified"`
	RecordingSHA256   string `json:"recording_sha256,omitempty"`
	TerminatedBy      string `json:"terminated_by,omitempty"`
}

// FlaggedCommandRow captures a high-risk command alert for auditor review.
type FlaggedCommandRow struct {
	SessionID  string `json:"session_id"`
	TargetName string `json:"target_name"`
	UserEmail  string `json:"user_email"`
	Command    string `json:"command"`
	Reason     string `json:"reason"`
	RecordedAt string `json:"recorded_at"`
}

// EvidencePack is the complete evidence, arranged for one framework.
type EvidencePack struct {
	GeneratedAt        string                   `json:"generated_at"`
	GeneratedAtAU      string                   `json:"generated_at_au"`
	WindowDays         int                      `json:"window_days"`
	WindowStart        string                   `json:"window_start"`
	WindowEnd          string                   `json:"window_end"`
	Organisation       string                   `json:"organisation"`
	DataResidency      string                   `json:"data_residency"`
	SliprailVersion    string                   `json:"sliprail_version"`
	Framework          Framework                `json:"framework"`
	Result             string                   `json:"result"`
	ResultSummary      string                   `json:"result_summary"`
	MaturityLevel      *int                     `json:"maturity_level,omitempty"` // only for a framework that has levels
	Source             string                   `json:"source"`
	ISMVersion         string                   `json:"ism_version"`
	Summary            Metrics                  `json:"summary"`
	AuditIntegrity     audit.VerificationResult `json:"audit_integrity"`
	Requirements       []ControlAssessment      `json:"requirements"`
	RelatedControls    []ControlAssessment      `json:"related_controls"`
	Gaps               []string                 `json:"gaps"`
	RecentRequests     []pam.AccessRequest      `json:"recent_requests"`
	BreakGlassRequests []pam.AccessRequest      `json:"break_glass_requests,omitempty"`
	RecentSessions     []SessionEvidenceRow     `json:"recent_sessions"`
	FlaggedCommands    []FlaggedCommandRow      `json:"flagged_commands,omitempty"`
}

// Service generates compliance evidence packs in JSON and printable HTML formats.
type Service struct {
	References References // the organisation's own numbers for the controls

	store  *store.Store
	db     *sql.DB
	cfg    *config.Config
	audit  *audit.Logger
	broker *broker.Broker
	pam    *pam.Service
	checks recordingChecks
}

// NewService constructs the compliance reporting service.
func NewService(st *store.Store, cfg *config.Config, auditLog *audit.Logger, credBroker *broker.Broker, pamSvc *pam.Service) *Service {
	return &Service{
		store:  st,
		db:     st.DB(),
		cfg:    cfg,
		audit:  auditLog,
		broker: credBroker,
		pam:    pamSvc,
	}
}

// RegisterRoutes attaches compliance summary, live posture diagnostics, and export endpoints to the HTTP server.
func (s *Service) RegisterRoutes(mux *http.ServeMux, srv *api.Server) {
	roles := []auth.Role{auth.RoleAdmin, auth.RoleAuditor}
	mux.Handle("GET /api/v1/compliance/summary", srv.RequireRoles(roles, s.handleSummary))
	mux.Handle("GET /api/v1/compliance/posture", srv.RequireRoles(roles, s.handlePosture))
	mux.Handle("GET /api/v1/compliance/export", srv.RequireRoles(roles, s.handleExport))
}

// Generate evaluates live Sliprail posture and telemetry over the past windowDays days, for the framework in the settings.
func (s *Service) Generate(ctx context.Context, windowDays int) (EvidencePack, error) {
	framework, ok := FrameworkByID(s.cfg.ComplianceFramework)
	if !ok {
		return EvidencePack{}, fmt.Errorf("unknown compliance framework %q", s.cfg.ComplianceFramework)
	}
	return s.generate(ctx, framework, windowDays, 0)
}

// generate builds the evidence. It may reuse checks of recordings that are younger than reuse.
func (s *Service) generate(ctx context.Context, framework Framework, windowDays int, reuse time.Duration) (EvidencePack, error) {
	if windowDays <= 0 || windowDays > 365 {
		windowDays = 30
	}

	now := store.NowUTC()
	windowStart := now.Add(-time.Duration(windowDays) * 24 * time.Hour)
	windowStartStr := store.FormatTime(windowStart)
	nowStr := store.FormatTime(now)

	targets, err := s.pam.ListTargets(ctx)
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load targets for compliance: %w", err)
	}
	creds, err := s.broker.List(ctx)
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load credentials for compliance: %w", err)
	}
	allRequests, err := s.pam.FindRequests(ctx, nil, pam.RequestFilter{Since: windowStart})
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load requests for compliance: %w", err)
	}
	allSessions, err := s.pam.FindSessions(ctx, nil, pam.SessionFilter{Since: windowStart})
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load sessions for compliance: %w", err)
	}
	var chainStatus audit.VerificationResult
	var sinkHealth audit.SinkHealth
	if s.audit != nil {
		chainStatus, err = s.audit.VerifyChain(ctx)
		if err != nil {
			return EvidencePack{}, fmt.Errorf("verify audit chain for compliance: %w", err)
		}
		sinkHealth = s.audit.SinkHealth()
	}
	caInfo, err := s.broker.GetSSHCAInfo(ctx)
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load ssh ca info for compliance: %w", err)
	}
	idleMins := int(s.cfg.SSHIdleTimeout.Minutes())
	if s.cfg.SSHIdleTimeout > 0 && idleMins == 0 {
		idleMins = 1
	}

	m := Metrics{
		TotalTargets:           len(targets),
		TotalCredentials:       len(creds),
		SSHStrictHostKey:       s.cfg.SSHStrictHostKey,
		SSHCAInitialised:       caInfo.Initialised,
		SSHCACertsIssued:       caInfo.CertsIssued,
		SSHIdleTimeoutMinutes:  idleMins,
		SessionBannerEnabled:   strings.TrimSpace(s.cfg.SessionBanner) != "",
		TicketPolicyConfigured: strings.TrimSpace(s.cfg.TicketPattern) != "",
		SIEMSinkConfigured:     sinkHealth.Configured,
		SIEMSinkHealthy:        sinkHealth.Healthy,
		SIEMSinkRequired:       sinkHealth.Required,
		AuthMode:               string(s.cfg.AuthMode),
		OIDCEnabled:            s.cfg.AuthMode == config.AuthModeOIDC || s.cfg.AuthMode == config.AuthModeHybrid,
		DemoModeActive:         s.cfg.DemoMode && s.cfg.AuthMode != config.AuthModeOIDC,
		SelfApprovalBlocked:    !s.cfg.AllowSelfApproval,
		LocalSignInEnabled:     s.cfg.AuthMode != config.AuthModeOIDC,
		OIDCRequiresMFA:        s.cfg.OIDC.RequireMFA,
		SignInHours:            s.cfg.SessionTTL.Hours(),
		ConsoleIdleMinutes:     s.cfg.ConsoleIdleTimeout.Minutes(),
		AuditHMACEnabled:       chainStatus.HMACChecked,
	}

	access, err := auth.ReviewStoredAccess(ctx, s.store, s.cfg)
	if err != nil {
		return EvidencePack{}, fmt.Errorf("review account access for compliance: %w", err)
	}
	m.AccessInactivityDays = access.Policy.InactivityDays
	m.AccessRevalidationDays = access.Policy.RevalidationDays
	m.AccountsSuspended = access.Summary.Suspended
	for _, r := range access.Reviews {
		if r.InactivityOverdue {
			m.AccountsOverdueInactive++
		}
		if r.RevalidationOverdue {
			m.AccountsOverdueRevalidation++
		}
	}

	for _, t := range targets {
		switch t.EAMTier {
		case 0:
			m.Tier0Targets++
		case 1:
			m.Tier1Targets++
		case 2:
			m.Tier2Targets++
		}
		if t.ApprovalsRequired >= 2 {
			m.DualApprovalTargets++
		}
		if t.RequireApproval {
			m.TargetsRequiringApproval++
		}
		if t.CredentialID != "" || t.UseSSHCA {
			m.TargetsWithVaultedCreds++
		}
		if t.UseSSHCA {
			m.TargetsWithSSHCA++
		}
		if t.AllowedDays != "" || t.WindowStart != "" {
			m.TargetsWithAccessWindows++
		}
		if t.ExclusiveSession {
			m.TargetsWithExclusiveLock++
		}
		if t.AllowedCIDRs != "" {
			m.TargetsWithCIDRAllowlist++
		}
		if t.AllowedPrincipals != "" {
			m.TargetsWithPrincipalScope++
		}
		if t.Approvers != "" {
			m.TargetsWithApprovers++
		}
		if t.IdleTimeoutMinutes > 0 {
			m.TargetsWithIdleOverride++
		}
		if t.Protocol == pam.ProtocolSSH && t.Enabled {
			m.SSHTargetsTotal++
			if strings.TrimSpace(t.HostKeyFingerprint) != "" {
				m.SSHTargetsPinned++
			}
		}
		if t.NetworkPath == pam.NetworkPathBlakTail {
			m.TargetsOnBlakTail++
		}
		if t.Protocol == pam.ProtocolRDP {
			m.RDPTargets++
		}
		proxied := t.Protocol == pam.ProtocolSSH ||
			(t.Protocol == pam.ProtocolRDP && s.cfg.GuacdAddr != "") ||
			(t.Protocol == pam.ProtocolKubernetes && t.CredentialID != "")
		if !proxied {
			m.UnproxiedTargets++
		}
	}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE revoked_at = '' AND expires_at > ?`, nowStr).Scan(&m.ActiveAutomationTokens); err != nil {
		return EvidencePack{}, fmt.Errorf("count active automation tokens: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM api_tokens WHERE revoked_at = '' AND expires_at > ? AND last_used_at > ? AND ',' || scopes || ',' LIKE '%,audit:read,%')`,
		nowStr, store.FormatTime(now.Add(-24*time.Hour))).Scan(&m.AuditLogCollected); err != nil {
		return EvidencePack{}, fmt.Errorf("find who collects the audit log: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_ca_revocations`).Scan(&m.SSHCARevokedCerts); err != nil {
		return EvidencePack{}, fmt.Errorf("count ssh ca revocations: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE locked_until != '' AND locked_until > ?`, nowStr).Scan(&m.LockedAccounts); err != nil {
		return EvidencePack{}, fmt.Errorf("count locked accounts: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE auth_provider = 'local' AND enabled = 1 AND totp_enabled = 0`).Scan(&m.LocalAccountsWithoutMFA); err != nil {
		return EvidencePack{}, fmt.Errorf("count local accounts without mfa: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(timestamp), '') FROM audit_events`).Scan(&m.OldestAuditEventAt); err != nil {
		return EvidencePack{}, fmt.Errorf("find oldest audit event: %w", err)
	}

	credMaxAgeDays := s.cfg.CredentialMaxAgeDays
	if credMaxAgeDays <= 0 {
		credMaxAgeDays = 90
	}
	staleCutoffStr := store.FormatTime(now.Add(-time.Duration(credMaxAgeDays) * 24 * time.Hour))
	m.CredentialMaxAgeDays = credMaxAgeDays

	for _, c := range creds {
		switch c.Provider {
		case broker.ProviderLocal:
			m.LocalVaultCredentials++
		case broker.ProviderKeyring:
			m.KeyringCredentials++
		case broker.ProviderAzureKeyVault:
			m.AzureKeyVaultCredentials++
		}
		if c.RotatedAt != "" && c.RotatedAt < staleCutoffStr {
			m.StaleCredentials++
		}
	}

	var recentReqs []pam.AccessRequest
	var breakGlassReqs []pam.AccessRequest
	var durationSum int
	for _, r := range allRequests {
		if r.CreatedAt < windowStartStr {
			continue
		}
		m.RequestsInWindow++
		// An approved request moves on to expired or revoked, so count approvals by when they
		// happened. Requests that were never approved are not grants and have no duration to report.
		approved := r.ApprovedAt != ""
		if approved {
			m.RequestsApproved++
			durationSum += r.DurationMinutes
			m.MaxGrantDurationMinutes = max(m.MaxGrantDurationMinutes, r.DurationMinutes)
		}
		switch r.Status {
		case pam.RequestDenied:
			m.RequestsDenied++
		case pam.RequestExpired:
			m.RequestsExpired++
			if approved {
				m.GrantsExpired++
			}
		case pam.RequestRevoked:
			m.RequestsRevoked++
		}
		if r.IsBreakGlass {
			m.BreakGlassRequests++
			if len(breakGlassReqs) < 25 {
				breakGlassReqs = append(breakGlassReqs, r)
			}
		}
		if len(recentReqs) < 25 {
			recentReqs = append(recentReqs, r)
		}
	}
	// An outstanding review stays a gap however old it is, so this is not limited to the period.
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE is_break_glass = 1 AND break_glass_reviewed_at = ''`).Scan(&m.BreakGlassUnreviewed); err != nil {
		return EvidencePack{}, fmt.Errorf("count unreviewed break-glass grants: %w", err)
	}
	if m.RequestsApproved > 0 {
		m.MeanGrantDurationMinutes = math.Round((float64(durationSum)/float64(m.RequestsApproved))*10) / 10
	}

	unchanged, err := s.unchangedRecordings(ctx, slices.DeleteFunc(slices.Clone(allSessions), func(ses pam.PAMSession) bool { return ses.StartedAt < windowStartStr }), reuse)
	if err != nil {
		return EvidencePack{}, err
	}
	var recentSes []SessionEvidenceRow
	for _, ses := range allSessions {
		if ses.StartedAt < windowStartStr {
			continue
		}
		m.SessionsInWindow++
		m.TotalAuditedCommands += ses.CommandCount
		m.FlaggedCommands += ses.FlaggedCommandCount
		if ses.Status == pam.SessionKilled {
			m.KilledSessions++
		}
		if ses.Status == pam.SessionExpired {
			m.ExpiredSessions++
		}

		recVerified := false
		if ses.HasRecording {
			m.RecordedSessions++
			if ses.Status == pam.SessionActive {
				m.OpenRecordings++
			} else if unchanged[ses.ID] {
				recVerified = true
				m.VerifiedRecordings++
			}
		}

		if len(recentSes) < 25 {
			recentSes = append(recentSes, SessionEvidenceRow{
				SessionID:         ses.ID,
				TargetName:        ses.TargetName,
				Protocol:          string(ses.Protocol),
				UserEmail:         ses.UserEmail,
				Status:            string(ses.Status),
				StartedAt:         ses.StartedAt,
				EndedAt:           ses.EndedAt,
				CommandCount:      ses.CommandCount,
				FlaggedCommands:   ses.FlaggedCommandCount,
				RecordingVerified: recVerified,
				RecordingSHA256:   ses.RecordingSHA256,
				TerminatedBy:      ses.TerminatedBy,
			})
		}
	}

	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM session_commands WHERE redacted = 1 AND recorded_at >= ?`,
		windowStartStr,
	).Scan(&m.RedactedPromptInputs); err != nil {
		return EvidencePack{}, fmt.Errorf("count redacted prompt inputs: %w", err)
	}

	flaggedRows, err := s.loadFlaggedCommands(ctx, windowStartStr)
	if err != nil {
		return EvidencePack{}, fmt.Errorf("load flagged commands for compliance: %w", err)
	}

	e8, related, gaps := evaluateControls(m, chainStatus)
	requirements, related := framework.arrange(e8, related)
	s.References.add(requirements)
	s.References.add(related)
	level, result, resultSummary := framework.result(requirements)

	auTime := formatAustralianTime(now)
	return EvidencePack{
		GeneratedAt:        nowStr,
		GeneratedAtAU:      auTime,
		WindowDays:         windowDays,
		WindowStart:        windowStartStr,
		WindowEnd:          nowStr,
		Organisation:       s.cfg.OrgName,
		DataResidency:      s.cfg.DataResidency,
		SliprailVersion:    config.Version,
		Framework:          framework,
		Result:             result,
		ResultSummary:      resultSummary,
		MaturityLevel:      level,
		Source:             framework.source(),
		ISMVersion:         ISMVersion(),
		Summary:            m,
		AuditIntegrity:     chainStatus,
		Requirements:       requirements,
		RelatedControls:    related,
		Gaps:               gaps,
		RecentRequests:     recentReqs,
		BreakGlassRequests: breakGlassReqs,
		RecentSessions:     recentSes,
		FlaggedCommands:    flaggedRows,
	}, nil
}

func (s *Service) loadFlaggedCommands(ctx context.Context, since string) ([]FlaggedCommandRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.session_id, s.target_name, s.user_email, c.command, c.flag_reason, c.recorded_at
		FROM session_commands c
		JOIN pam_sessions s ON s.id = c.session_id
		WHERE c.flagged = 1 AND c.recorded_at >= ?
		ORDER BY c.recorded_at DESC
		LIMIT 25`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []FlaggedCommandRow
	for rows.Next() {
		var r FlaggedCommandRow
		if err := rows.Scan(&r.SessionID, &r.TargetName, &r.UserEmail, &r.Command, &r.Reason, &r.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// australianDate converts a stored UTC timestamp to a calendar date in the organisation's zone.
func australianDate(stored string) string {
	t, err := store.ParseTime(stored)
	if err != nil || t.IsZero() {
		return stored
	}
	return t.In(store.ReportZone).Format("2 Jan 2006")
}

func formatAustralianTime(t time.Time) string {
	return t.In(store.ReportZone).Format("02 Jan 2006 15:04 MST")
}

func (s *Service) handleSummary(w http.ResponseWriter, r *http.Request) {
	framework, ok := s.framework(w, r)
	if !ok {
		return
	}
	days := parseDays(r.URL.Query().Get("days"))
	pack, err := s.generate(r.Context(), framework, days, reuseChecks)
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	api.WriteJSON(w, http.StatusOK, pack)
}

// framework reads the framework that was asked for, or uses the one in the settings.
func (s *Service) framework(w http.ResponseWriter, r *http.Request) (Framework, bool) {
	id := cmp.Or(r.URL.Query().Get("framework"), s.cfg.ComplianceFramework)
	framework, ok := FrameworkByID(id)
	if !ok {
		api.WriteError(w, http.StatusBadRequest, "unsupported framework (expected essential-eight or asd-essentials)")
	}
	return framework, ok
}

func (s *Service) handleExport(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	days := parseDays(r.URL.Query().Get("days"))
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "html" && format != "csv" {
		api.WriteError(w, http.StatusBadRequest, "unsupported format (expected json, html, or csv)")
		return
	}

	framework, ok := s.framework(w, r)
	if !ok {
		return
	}
	pack, err := s.generate(r.Context(), framework, days, 0)
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var (
		buf         bytes.Buffer
		contentType string
		disposition string
	)
	switch format {
	case "json":
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(pack); err != nil {
			api.WriteError(w, http.StatusInternalServerError, "failed to encode JSON compliance pack")
			return
		}
		contentType = "application/json; charset=utf-8"
		disposition = fmt.Sprintf(`attachment; filename="sliprail-%s-evidence-%dd.json"`, framework.ID, days)
	case "html":
		if err := RenderHTML(&buf, pack); err != nil {
			api.WriteError(w, http.StatusInternalServerError, "failed to render HTML compliance report")
			return
		}
		contentType = "text/html; charset=utf-8"
		if r.URL.Query().Get("download") == "1" {
			disposition = fmt.Sprintf(`attachment; filename="sliprail-%s-report-%dd.html"`, framework.ID, days)
		}
	case "csv":
		if err := RenderControlsCSV(&buf, pack); err != nil {
			api.WriteError(w, http.StatusInternalServerError, "failed to render CSV compliance controls matrix")
			return
		}
		contentType = "text/csv; charset=utf-8"
		disposition = fmt.Sprintf(`attachment; filename="sliprail-%s-controls-%dd.csv"`, framework.ID, days)
	}

	if s.audit != nil && user != nil {
		_, _ = s.audit.Record(r.Context(), audit.Entry{
			Action:     "compliance.exported",
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"format":      format,
				"framework":   framework.ID,
				"window_days": days,
				"result":      pack.Result,
				"chain_valid": pack.AuditIntegrity.Valid,
			},
		})
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if disposition != "" {
		w.Header().Set("Content-Disposition", disposition)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func recordingPathContained(recordingsDir, path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	baseDir := strings.TrimSpace(recordingsDir)
	if baseDir == "" {
		return false
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	baseInfo, err := os.Lstat(absBase)
	if err != nil || baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return false
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(realBase, realPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func neutraliseCSVCell(s string) string {
	return audit.SanitiseCSVCell(s)
}

// RenderControlsCSV writes a formula-injection-safe CSV matrix of the framework's requirements and the related controls
// suitable for GRC tools and spreadsheet auditor reviews.
func RenderControlsCSV(w io.Writer, pack EvidencePack) error {
	cw := csv.NewWriter(w)
	level := "" // empty for a framework without maturity levels
	if pack.MaturityLevel != nil {
		level = fmt.Sprintf("ML%d", *pack.MaturityLevel)
	}
	header := []string{
		"organisation",
		"generated_at_au",
		"window_days",
		"calculated_maturity_level",
		"framework",
		"control_id",
		"maturity_level",
		"title",
		"status",
		"evidence",
		"recommendation",
		"reference",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	writeRow := func(c ControlAssessment) error {
		return cw.Write([]string{
			neutraliseCSVCell(pack.Organisation),
			neutraliseCSVCell(pack.GeneratedAtAU),
			strconv.Itoa(pack.WindowDays),
			level,
			neutraliseCSVCell(c.Framework),
			neutraliseCSVCell(c.ControlID),
			neutraliseCSVCell(c.MaturityLevel),
			neutraliseCSVCell(c.Title),
			neutraliseCSVCell(strings.ToUpper(string(c.Status))),
			neutraliseCSVCell(c.Evidence),
			neutraliseCSVCell(c.Recommendation),
			neutraliseCSVCell(c.Reference),
		})
	}
	for _, c := range pack.Requirements {
		if err := writeRow(c); err != nil {
			return err
		}
	}
	for _, c := range pack.RelatedControls {
		if err := writeRow(c); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func parseDays(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 || n > 365 {
		return 30
	}
	return n
}

func selectControls(controls []ControlAssessment, external bool) []ControlAssessment {
	var out []ControlAssessment
	for _, c := range controls {
		if (c.Status == StatusExternal) == external {
			out = append(out, c)
		}
	}
	return out
}

func statusLabel(s ControlStatus) string {
	switch s {
	case StatusMet:
		return "Met"
	case StatusPartial:
		return "Partly met"
	case StatusAttention:
		return "Not met"
	case StatusExternal:
		return "Evidence elsewhere"
	}
	return string(s)
}

// RenderHTML renders a clean, self-contained, printable Australian compliance evidence report.
func RenderHTML(w io.Writer, pack EvidencePack) error {
	return reportTemplate.Execute(w, pack)
}

var reportTemplate = template.Must(template.New("sliprail-compliance").Funcs(template.FuncMap{
	"fontFaces": fontFaces,
	"upper":     strings.ToUpper,
	"short": func(s string) string {
		if len(s) > 16 {
			return s[:16]
		}
		return s
	},
	"assessed":    func(cs []ControlAssessment) []ControlAssessment { return selectControls(cs, false) },
	"external":    func(cs []ControlAssessment) []ControlAssessment { return selectControls(cs, true) },
	"statusLabel": statusLabel,
	"auDate":      australianDate,
}).Parse(`{{define "control"}}
        <tr>
          <td><strong class="mono">{{.ControlID}}</strong>{{if .MaturityLevel}}<br><span class="meta">{{.MaturityLevel}}</span>{{end}}{{if .Reference}}<br><span class="meta">{{.Reference}}</span>{{end}}</td>
          <td class="requirement">{{.Title}}</td>
          <td><span class="badge badge-{{.Status}}">{{statusLabel .Status}}</span></td>
          <td>
            {{.Evidence}}
            {{if .Recommendation}}<div class="meta" style="margin-top:4px;"><strong>Action:</strong> {{.Recommendation}}</div>{{end}}
          </td>
        </tr>{{end}}{{define "external-control"}}
        <tr>
          <td><strong class="mono">{{.ControlID}}</strong>{{if .MaturityLevel}}<br><span class="meta">{{.MaturityLevel}}</span>{{end}}{{if .Reference}}<br><span class="meta">{{.Reference}}</span>{{end}}</td>
          <td class="requirement">{{.Title}}</td>
          <td>{{.Evidence}}</td>
        </tr>{{end}}<!DOCTYPE html>
<html lang="en-AU">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Privileged access evidence: {{.Organisation}}</title>
  <style>
    {{fontFaces}}
    :root {
      --paper: #ffffff;
      --surface: #f8fafb;
      --rule: #dde3e5;
      --ink: #15211f;
      --muted: #556366;
      --brand: #045b57;
      --ok: #1d8055;
      --warn: #d08c1e;
      --bad: #b3262b;
    }
    * { box-sizing: border-box; }
    body {
      font-family: "IBM Plex Sans", "Segoe UI", system-ui, sans-serif;
      font-variant-numeric: tabular-nums;
      color: var(--ink);
      background: var(--paper);
      margin: 0;
      padding: 40px;
      line-height: 1.5;
      font-size: 14px;
    }
    .container { max-width: 1040px; margin: 0 auto; }
    .brand { display: flex; align-items: center; gap: 10px; font-size: 18px; font-weight: 600; letter-spacing: -0.02em; }
    .brand svg { width: 24px; height: 24px; }
    header {
      border-bottom: 1px solid var(--rule);
      padding-bottom: 24px;
      margin-bottom: 24px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 24px;
    }
    h1 { margin: 28px 0 10px 0; font-size: 26px; line-height: 1.2; font-weight: 600; letter-spacing: -0.015em; }
    h2 { margin: 36px 0 8px 0; font-size: 17px; font-weight: 600; letter-spacing: -0.01em; }
    strong { font-weight: 600; }
    .meta { color: var(--muted); font-size: 13px; }
    .print-btn {
      background: var(--brand);
      color: #fff;
      border: none;
      padding: 9px 14px;
      border-radius: 5px;
      font: inherit;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }
    .maturity-banner {
      border: 1px solid var(--rule);
      border-radius: 7px;
      padding: 18px 20px;
      margin-bottom: 12px;
      display: grid;
      grid-template-columns: 1fr 1.2fr;
      gap: 32px;
    }
    .maturity-level { font-size: 22px; font-weight: 500; letter-spacing: -0.02em; margin-top: 4px; }
    .grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 1px;
      margin: 20px 0 24px 0;
      background: var(--rule);
      border: 1px solid var(--rule);
      border-radius: 7px;
      overflow: hidden;
    }
    .card { background: var(--paper); padding: 14px 16px; }
    .card .label { font-size: 13px; color: var(--muted); }
    .card .value { font-size: 22px; font-weight: 500; letter-spacing: -0.02em; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; border-top: 1px solid var(--rule); }
    th, td { border-bottom: 1px solid var(--rule); padding: 9px 12px 9px 0; text-align: left; vertical-align: top; }
    th { color: var(--muted); font-weight: 500; }
    .badge { white-space: nowrap; font-weight: 500; }
    .badge::before { content: ""; display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 7px; background: var(--muted); }
    .badge-met::before { background: var(--ok); }
    .badge-partial::before { background: var(--warn); }
    .badge-attention::before { background: var(--bad); }
    .requirement { white-space: pre-line; }
    .mono { font-family: "IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace; font-size: 12px; }
    .callout { background: var(--surface); border-radius: 7px; padding: 14px 18px; margin: 16px 0; overflow-wrap: anywhere; }
    .signoff { margin-top: 36px; border: 1px solid var(--rule); border-radius: 7px; padding: 18px 20px; page-break-inside: avoid; }
    .signoff-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px 32px; margin-top: 12px; }
    .signoff-line { border-bottom: 1px solid var(--muted); padding-top: 26px; font-size: 13px; color: var(--muted); }
    ul.gaps { margin: 8px 0; padding-left: 20px; }
    ul.gaps li { margin-bottom: 6px; }
    footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--rule); color: var(--muted); font-size: 12px; display: flex; justify-content: space-between; gap: 24px; }
    @media (max-width: 720px) { body { padding: 20px; } .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .maturity-banner, .signoff-grid { grid-template-columns: 1fr; } }
    @media print {
      body { padding: 0; font-size: 12px; }
      .print-btn { display: none; }
      h2 { page-break-after: avoid; }
      tr { page-break-inside: avoid; }
    }
  </style>
</head>
<body>
  <main class="container">
    <header>
      <div>
        <div class="brand"><svg viewBox="0 0 32 32" aria-hidden="true"><path fill="#15211f" d="M2 4h24v5H7v4H2zM26 28H2v-5h19v-4h5z"/><path fill="#0c6b66" d="M10 13.5h22v5H10z"/></svg>Sliprail</div>
        <h1>Privileged access evidence</h1>
        <div class="meta">
          {{.Organisation}}. Data location: {{.DataResidency}}.<br>
          Last {{.WindowDays}} days: {{auDate .WindowStart}} to {{auDate .WindowEnd}}. Generated {{.GeneratedAtAU}}.<br>
          {{.Source}}
        </div>
      </div>
      <button id="print-btn" class="print-btn" type="button">Print or save as PDF</button>
    </header>

    <div class="maturity-banner">
      <div>
        <div class="meta">{{.Framework.Subject}}: what Sliprail can assess</div>
        <div class="maturity-level">{{.Result}}</div>
      </div>
      <div>{{.ResultSummary}}</div>
    </div>
    <p class="meta"><strong>{{.Framework.NoticeTitle}}</strong> {{.Framework.Notice}}</p>

    {{if .Gaps}}
    <h2>What to fix</h2>
    <ul class="gaps">
      {{range .Gaps}}<li>{{.}}</li>{{end}}
    </ul>
    {{end}}

    <div class="grid">
      <div class="card">
        <div class="label">Targets</div>
        <div class="value">{{.Summary.TotalTargets}}</div>
        <div class="meta">{{.Summary.Tier0Targets}} in Tier 0, {{.Summary.DualApprovalTargets}} with two approvers</div>
      </div>
      <div class="card">
        <div class="label">Requests</div>
        <div class="value">{{.Summary.RequestsInWindow}}</div>
        <div class="meta">{{.Summary.BreakGlassRequests}} for emergency access, {{.Summary.BreakGlassUnreviewed}} not reviewed</div>
      </div>
      <div class="card">
        <div class="label">Recorded sessions</div>
        <div class="value">{{.Summary.RecordedSessions}} of {{.Summary.SessionsInWindow}}</div>
        <div class="meta">{{.Summary.VerifiedRecordings}} checked, {{.Summary.FlaggedCommands}} commands with an alert</div>
      </div>
      <div class="card">
        <div class="label">Audit log</div>
        <div class="value">{{if .AuditIntegrity.Valid}}Intact{{else}}Broken{{end}}</div>
        <div class="meta">{{.AuditIntegrity.TotalEvents}} events checked</div>
      </div>
    </div>

    <div class="callout">
      <strong>Audit log check:</strong>
      Sliprail checked the hash chain of <strong>{{.AuditIntegrity.TotalEvents}}</strong> events
      (numbers {{.AuditIntegrity.FirstSeq}} to {{.AuditIntegrity.LastSeq}}).
      Last SHA-256: <span class="mono">{{.AuditIntegrity.HeadHash}}</span>.
      Sliprail runs on infrastructure chosen by the organisation, which declares its data location as {{.DataResidency}}.
    </div>

    <h2>Other settings</h2>
    <div class="grid">
      <div class="card">
        <div class="label">SSH certificates</div>
        <div class="value">{{if .Summary.SSHCAInitialised}}On{{else}}Off{{end}}</div>
        <div class="meta">{{.Summary.TargetsWithSSHCA}} targets, {{.Summary.SSHCACertsIssued}} certificates issued</div>
      </div>
      <div class="card">
        <div class="label">Credentials due for a change</div>
        <div class="value">{{.Summary.StaleCredentials}} of {{.Summary.TotalCredentials}}</div>
        <div class="meta">After {{.Summary.CredentialMaxAgeDays}} days</div>
      </div>
      <div class="card">
        <div class="label">Targets with extra limits</div>
        <div class="meta" style="margin-top:6px;">{{.Summary.TargetsWithCIDRAllowlist}} by network, {{.Summary.TargetsWithAccessWindows}} by time, {{.Summary.TargetsWithExclusiveLock}} for one person at a time, {{.Summary.TargetsOnBlakTail}} only through BlakTail</div>
      </div>
      <div class="card">
        <div class="label">SIEM</div>
        <div class="value">{{if .Summary.SIEMSinkConfigured}}{{if .Summary.SIEMSinkHealthy}}Connected{{else}}Failing{{end}}{{else}}Not connected{{end}}</div>
        <div class="meta">{{.Summary.ActiveAutomationTokens}} read-only API tokens. Sessions end after {{.Summary.SSHIdleTimeoutMinutes}} idle minutes.</div>
      </div>
    </div>

    <h2>{{.Framework.Heading}}</h2>
    <p class="meta">Requirement text is quoted from the ISM.{{if .MaturityLevel}} Each maturity level also includes the levels below it.{{end}}</p>
    <table>
      <thead>
        <tr>
          <th style="width: 13%">Control</th>
          <th style="width: 30%">Requirement</th>
          <th style="width: 11%">Status</th>
          <th>Evidence from Sliprail</th>
        </tr>
      </thead>
      <tbody>
        {{range assessed .Requirements}}{{template "control" .}}{{end}}
      </tbody>
    </table>

    <h2>Requirements that need evidence from elsewhere</h2>
    <p class="meta">Sliprail cannot observe these. An assessor will ask for them separately.</p>
    <table>
      <thead>
        <tr>
          <th style="width: 13%">Control</th>
          <th style="width: 41%">Requirement</th>
          <th>Evidence to provide</th>
        </tr>
      </thead>
      <tbody>
        {{range external .Requirements}}{{template "external-control" .}}{{end}}
      </tbody>
    </table>

    <h2>{{.Framework.RelatedHeading}}</h2>
    <table>
      <thead>
        <tr>
          <th style="width: 13%">Control</th>
          <th style="width: 30%">Requirement</th>
          <th style="width: 11%">Status</th>
          <th>Evidence from Sliprail</th>
        </tr>
      </thead>
      <tbody>
        {{range assessed .RelatedControls}}{{template "control" .}}{{end}}
        {{range external .RelatedControls}}{{template "control" .}}{{end}}
      </tbody>
    </table>

    {{if .BreakGlassRequests}}
    <h2>Emergency access</h2>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th>Person</th>
          <th>Ticket</th>
          <th>Reason</th>
          <th>Review</th>
        </tr>
      </thead>
      <tbody>
        {{range .BreakGlassRequests}}
        <tr>
          <td>{{.TargetName}}</td>
          <td>{{.RequesterEmail}}</td>
          <td class="mono">{{.TicketRef}}</td>
          <td>{{.Reason}}</td>
          <td>{{if .BreakGlassReviewedAt}}Reviewed by {{.BreakGlassReviewedBy}}: {{.BreakGlassReviewNote}}{{else}}<strong>Not reviewed yet</strong>{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}

    {{if .FlaggedCommands}}
    <h2>Commands that raised an alert</h2>
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Target</th>
          <th>Person</th>
          <th>Command</th>
          <th>Why</th>
        </tr>
      </thead>
      <tbody>
        {{range .FlaggedCommands}}
        <tr>
          <td class="mono">{{.RecordedAt}}</td>
          <td>{{.TargetName}}</td>
          <td>{{.UserEmail}}</td>
          <td class="mono">{{.Command}}</td>
          <td>{{.Reason}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}

    <h2>Recent sessions</h2>
    {{if .RecentSessions}}
    <table>
      <thead>
        <tr>
          <th>Session</th>
          <th>Target</th>
          <th>Protocol</th>
          <th>Person</th>
          <th>Status</th>
          <th>Commands</th>
          <th>Recording SHA-256</th>
        </tr>
      </thead>
      <tbody>
        {{range .RecentSessions}}
        <tr>
          <td class="mono">{{short .SessionID}}</td>
          <td>{{.TargetName}}</td>
          <td>{{upper .Protocol}}</td>
          <td>{{.UserEmail}}</td>
          <td>{{.Status}}</td>
          <td>{{.CommandCount}}{{if gt .FlaggedCommands 0}} ({{.FlaggedCommands}} flagged){{end}}</td>
          <td class="mono">{{if .RecordingSHA256}}{{short .RecordingSHA256}} ({{if .RecordingVerified}}matches{{else}}does not match{{end}}){{else}}n/a{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}
    <p class="meta">Nobody connected in this time.</p>
    {{end}}

    <div class="signoff">
      <strong>Sign-off</strong>
      <div class="meta" style="margin-top:4px;">
        Last SHA-256 in the audit log: <span class="mono">{{.AuditIntegrity.HeadHash}}</span><br>
        To check the evidence yourself: <span class="mono">sliprail verify-audit --db /data/sliprail.db</span>, <span class="mono">sliprail verify-archive --file &lt;archive.zip&gt;</span>, <span class="mono">sliprail verify-bundle --file &lt;bundle.zip&gt;</span>
      </div>
      <div class="signoff-grid">
        <div class="signoff-line">Name and role</div>
        <div class="signoff-line">Date</div>
        <div class="signoff-line">Signature</div>
        <div class="signoff-line">Reference</div>
      </div>
    </div>

    <footer>
      <span>Sliprail {{.SliprailVersion}}</span>
      <span>Data held in {{.DataResidency}}</span>
    </footer>
  </main>
  <script>document.getElementById("print-btn").addEventListener("click",function(){window.print();});</script>
</body>
</html>
`))
