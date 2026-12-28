package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"version":        config.Version,
		"data_residency": s.Cfg.DataResidency,
	})
}

func (s *Server) handleHealthzAudit(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":      "degraded",
			"chain_valid": false,
		})
		return
	}
	sinkHealth := s.Audit.SinkHealth()
	chain, err := s.Audit.Status(r.Context())
	if err != nil || !chain.Valid || (sinkHealth.Configured && !sinkHealth.Healthy) {
		WriteJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":      "degraded",
			"chain_valid": err == nil && chain.Valid,
			"sink":        sinkHealth,
		})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"chain_valid": true,
		"head_hash":   chain.HeadHash,
		"sink":        sinkHealth,
	})
}

type dataFolder struct{ name, path string }

// dataFolders are the folders that must have space, or nobody can sign in or connect.
func (s *Server) dataFolders() (folders []dataFolder) {
	if db := s.Cfg.DBPath; db != "" && db != ":memory:" && !strings.HasPrefix(db, "file:") {
		folders = append(folders, dataFolder{"database", filepath.Dir(db)})
	}
	if dir := strings.TrimSpace(s.Cfg.RecordingsDir); dir != "" {
		folders = append(folders, dataFolder{"recordings", dir})
	}
	return folders
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Ping(r.Context()); err != nil {
		WriteError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	recStatus := "ok"
	if dir := strings.TrimSpace(s.Cfg.RecordingsDir); dir != "" {
		if info, err := os.Lstat(dir); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				WriteError(w, http.StatusServiceUnavailable, "recordings path is not a regular directory")
				return
			}
		} else if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
				WriteError(w, http.StatusServiceUnavailable, "recordings directory unavailable")
				return
			}
		} else {
			WriteError(w, http.StatusServiceUnavailable, "recordings directory unavailable")
			return
		}
	}
	for _, folder := range s.dataFolders() {
		if free, known := store.FreeSpace(folder.path); known && free < store.NoSpace {
			WriteError(w, http.StatusServiceUnavailable, "the disk with the "+folder.name+" is full")
			return
		}
	}
	WriteJSON(w, http.StatusOK, map[string]string{
		"status":         "ready",
		"database":       "ok",
		"recordings_dir": recStatus,
	})
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	var personas []auth.DemoPersona
	if s.Cfg.DemoMode && s.Cfg.AuthMode != config.AuthModeOIDC {
		personas = auth.BuiltinDemoPersonas
	}
	credMaxAge := s.Cfg.CredentialMaxAgeDays
	if credMaxAge <= 0 {
		credMaxAge = 90
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"org_name":                s.Cfg.OrgName,
		"data_residency":          s.Cfg.DataResidency,
		"version":                 config.Version,
		"auth_mode":               s.Cfg.AuthMode,
		"oidc_enabled":            s.Cfg.AuthMode == config.AuthModeOIDC || s.Cfg.AuthMode == config.AuthModeHybrid,
		"oidc_provider":           s.Cfg.OIDC.ProviderName(),
		"local_enabled":           s.Cfg.AuthMode == config.AuthModeLocal || s.Cfg.AuthMode == config.AuthModeHybrid,
		"demo_mode":               s.Cfg.DemoMode && s.Cfg.AuthMode != config.AuthModeOIDC,
		"allow_self_approval":     s.Cfg.AllowSelfApproval,
		"rdp_guacd_enabled":       strings.TrimSpace(s.Cfg.GuacdAddr) != "",
		"rdp_ticket_enabled":      strings.TrimSpace(s.Cfg.RDPGatewaySecret) != "",
		"ssh_bastion_enabled":     strings.TrimSpace(s.Cfg.SSHListenAddr) != "",
		"ticket_pattern":          s.Cfg.TicketPattern,
		"credential_max_age_days": credMaxAge,
		"idle_timeout_seconds":    int(s.Cfg.ConsoleIdleTimeout.Seconds()),
		"time_zone":               store.ReportZone.String(),
		"demo_personas":           personas,
	})
}

// writeRateLimited answers for a password or code that was not checked because too many were wrong.
func writeRateLimited(w http.ResponseWriter, err error) bool {
	var limited *auth.RateLimitedError
	if !errors.As(err, &limited) {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(limited.RetryAfter.Seconds())+1))
	WriteError(w, http.StatusTooManyRequests, err.Error())
	return true
}

func (s *Server) handleLocalLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code,omitempty"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	clientIP := auth.ClientIP(r)
	if allowed, retryAfter := s.Auth.CheckLoginRateLimit(r.Context(), body.Email, clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		WriteError(w, http.StatusTooManyRequests, "too many failed sign-in attempts; please try again shortly")
		return
	}
	user, token, exp, err := s.Auth.AuthenticateLocalWithTOTP(r.Context(), body.Email, body.Password, body.TOTPCode, clientIP, r.UserAgent())
	if writeRateLimited(w, err) {
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAuthModeDisabled):
			WriteError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrAccountDisabled):
			WriteError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrAccountLocked):
			w.Header().Set("Retry-After", "900")
			WriteError(w, http.StatusLocked, err.Error())
		case errors.Is(err, auth.ErrMFARequired):
			WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":        err.Error(),
				"mfa_required": true,
			})
		case errors.Is(err, auth.ErrInvalidMFACode):
			WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":        err.Error(),
				"mfa_required": true,
			})
		default:
			WriteError(w, http.StatusUnauthorized, "invalid email or password")
		}
		return
	}
	auth.SetSessionCookie(w, token, exp, s.Cfg.CookieSecure)
	WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	user, token, exp, err := s.Auth.AuthenticateDemoPersona(r.Context(), body.Email, auth.ClientIP(r), r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAuthModeDisabled):
			WriteError(w, http.StatusForbidden, "demo login is disabled")
		case errors.Is(err, auth.ErrAccountDisabled):
			WriteError(w, http.StatusForbidden, err.Error())
		case errors.Is(err, auth.ErrAccountLocked):
			w.Header().Set("Retry-After", "900")
			WriteError(w, http.StatusLocked, err.Error())
		default:
			WriteError(w, http.StatusUnauthorized, err.Error())
		}
		return
	}
	auth.SetSessionCookie(w, token, exp, s.Cfg.CookieSecure)
	WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	client := s.Auth.OIDCClient()
	if client == nil {
		WriteError(w, http.StatusNotFound, "OIDC authentication is not enabled")
		return
	}
	page := auth.ConsolePage(r.URL.Query().Get("page"))
	authURL, err := client.BeginAuth(r.Context(), w)
	if err != nil {
		log.Printf("sign-in could not start: %v", err)
		signInFailed(w, r, page, http.StatusBadGateway, "provider", "failed to initiate OIDC login: "+err.Error())
		return
	}
	client.RememberPage(w, page)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	client := s.Auth.OIDCClient()
	if client == nil {
		WriteError(w, http.StatusNotFound, "OIDC authentication is not enabled")
		return
	}
	page := client.PageAfterSignIn(w, r)
	ident, err := client.HandleCallback(r.Context(), w, r)
	if err != nil {
		action := "auth.oidc_callback"
		severity := "medium"
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, auth.ErrOIDCTenantMismatch):
			action = "auth.oidc_tenant_refused"
			severity = "high"
			status = http.StatusForbidden
		case errors.Is(err, auth.ErrOIDCMFARequired), errors.Is(err, auth.ErrOIDCMFAUnknown):
			action = "auth.oidc_mfa_refused"
			severity = "high"
			status = http.StatusForbidden
		case errors.Is(err, auth.ErrOIDCEmailUnverified):
			action = "auth.oidc_email_unverified"
			severity = "high"
			status = http.StatusForbidden
		}
		if s.Audit != nil { // anyone can call this, with an answer that no identity provider gave
			s.Audit.RecordOften(r.Context(), "address "+auth.NetworkKey(auth.ClientIP(r)), "errors", err.Error(), audit.Entry{
				Action:   action,
				Outcome:  "denied",
				Severity: severity,
				ClientIP: auth.ClientIP(r),
				Details:  map[string]any{"error": err.Error()},
			})
		}
		if !errors.Is(err, auth.ErrOIDCExpired) {
			s.logWithoutAdministrator(r.Context(), "a sign-in failed: %v", err)
		}
		signInFailed(w, r, page, status, signInProblem(err), "OIDC sign-in failed: "+err.Error())
		return
	}
	user, token, exp, err := s.Auth.UpsertOIDCUser(r.Context(), ident, auth.ClientIP(r), r.UserAgent())
	if err != nil {
		if !errors.Is(err, auth.ErrOIDCSubjectMismatch) && s.Audit != nil {
			_, _ = s.Audit.Record(r.Context(), audit.Entry{
				Action:     "auth.oidc_callback",
				Outcome:    "denied",
				Severity:   "medium",
				ActorEmail: ident.Email,
				ClientIP:   auth.ClientIP(r),
				Details:    map[string]any{"error": err.Error()},
			})
		}
		signInFailed(w, r, page, http.StatusForbidden, signInProblem(err), "failed to provision OIDC session: "+err.Error())
		return
	}
	if user.Role != auth.RoleAdmin {
		s.logWithoutAdministrator(r.Context(), "%s signed in as %s, because SLIPRAIL_OIDC_ADMIN_GROUP (%q) is not among the groups %q and app roles %q that the identity provider sent",
			user.Email, user.Role, s.Cfg.OIDC.AdminGroup, ident.Groups, ident.Roles)
	}
	auth.SetSessionCookie(w, token, exp, s.Cfg.CookieSecure)
	http.Redirect(w, r, page, http.StatusFound)
}

// logWithoutAdministrator writes to the server log as long as nobody is an administrator. The same is in the audit log, but nobody
// can open that yet. Anyone can cause these lines, so there are only a few in a minute, and each stays one line.
func (s *Server) logWithoutAdministrator(ctx context.Context, format string, args ...any) {
	if has, err := s.Auth.HasAdministrator(ctx); err != nil || has {
		return
	}
	const most = 5
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if time.Since(s.setupSince) > time.Minute {
		if s.setupLines > most {
			log.Printf("there is no administrator yet: %d more problems like the last ones", s.setupLines-most)
		}
		s.setupSince, s.setupLines = time.Now(), 0
	}
	if s.setupLines++; s.setupLines > most {
		return
	}
	text := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, fmt.Sprintf(format, args...))
	log.Print("there is no administrator yet: " + strings.ToValidUTF8(text[:min(len(text), 2000)], ""))
}

// signInFailed sends a person in a browser back to the sign-in page, which explains the problem in its own words. Any
// other client gets the details. The page that the person wanted stays in the address for the next try.
func signInFailed(w http.ResponseWriter, r *http.Request, page string, status int, problem, details string) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		// The console reads the first reason, so a link cannot bring its own.
		address := "/?signin=" + problem
		if _, rest, ok := strings.Cut(page, "?"); ok {
			address += "&" + rest
		}
		http.Redirect(w, r, address, http.StatusFound)
		return
	}
	WriteError(w, status, details)
}

// signInProblem names the reason why a sign-in failed. The console has a text for each, in lib/auth.ts.
func signInProblem(err error) string {
	for _, known := range []struct {
		err     error
		problem string
	}{
		{auth.ErrOIDCTenantMismatch, "tenant"},
		{auth.ErrOIDCMFARequired, "mfa"},
		{auth.ErrOIDCMFAUnknown, "mfa-unknown"},
		{auth.ErrOIDCEmailUnverified, "email"},
		{auth.ErrOIDCSubjectMismatch, "account"},
		{auth.ErrAccessSuspended, "suspended"}, // before the next one, which it is a kind of
		{auth.ErrAccountDisabled, "disabled"},
		{auth.ErrOIDCRefused, "refused"},
		{auth.ErrOIDCExpired, "expired"},
	} {
		if errors.Is(err, known.err) {
			return known.problem
		}
	}
	return "failed"
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	rawToken := auth.ExtractSessionToken(r)
	_ = s.Auth.Logout(r.Context(), rawToken, user, auth.ClientIP(r), r.URL.Query().Get("reason") == "idle")
	auth.ClearSessionCookie(w, s.Cfg.CookieSecure)
	WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]any{
		"user": auth.UserFromContext(r.Context()),
	})
}

func (s *Server) handleListOwnSessions(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	sessions, err := s.Auth.ListOwnSessions(r.Context(), u, auth.ExtractSessionToken(r))
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleRevokeOwnSession(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	if err := s.Auth.RevokeOwnSession(r.Context(), u, auth.ClientIP(r), r.PathValue("id")); err != nil {
		switch {
		case errors.Is(err, auth.ErrAuthSessionNotFound):
			WriteError(w, http.StatusNotFound, err.Error())
		case errors.Is(err, auth.ErrSessionInvalid):
			WriteError(w, http.StatusUnauthorized, err.Error())
		default:
			WriteError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		RevokeTokens    bool   `json:"revoke_api_tokens"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	clientIP := auth.ClientIP(r)
	if allowed, retryAfter := s.Auth.CheckLoginRateLimit(r.Context(), u.Email, clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		WriteError(w, http.StatusTooManyRequests, "too many failed verification attempts; please try again shortly")
		return
	}
	change, err := s.Auth.ChangeOwnPassword(
		r.Context(),
		u,
		clientIP,
		auth.ExtractSessionToken(r),
		body.CurrentPassword,
		body.NewPassword,
		body.RevokeTokens,
	)
	if writeRateLimited(w, err) {
		return
	}
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCurrentPassword) {
			WriteError(w, http.StatusUnauthorized, err.Error())
			return
		}
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"changed":                true,
		"other_sessions_revoked": change.SessionsRevoked,
		"api_tokens_revoked":     change.TokensRevoked,
		"active_api_tokens":      change.TokensLeft,
	})
}

func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	enrol, err := s.Auth.BeginTOTPEnrolment(r.Context(), auth.UserFromContext(r.Context()))
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"enrolment": enrol})
}

func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	clientIP := auth.ClientIP(r)
	if allowed, retryAfter := s.Auth.CheckLoginRateLimit(r.Context(), u.Email, clientIP); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		WriteError(w, http.StatusTooManyRequests, "too many failed MFA verification attempts; please try again shortly")
		return
	}
	if err := s.Auth.ConfirmTOTPEnrolment(r.Context(), u, clientIP, body.Code); err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, getErr := s.Auth.GetUserByID(r.Context(), u.ID)
	if getErr != nil {
		fallback := *u
		fallback.TOTPEnabled = true
		updated = &fallback
	}
	WriteJSON(w, http.StatusOK, map[string]any{"totp_enabled": true, "user": updated})
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserID string `json:"user_id,omitempty"`
		Code   string `json:"code,omitempty"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	clientIP := auth.ClientIP(r)
	isSelfDisable := strings.TrimSpace(body.UserID) == "" || strings.TrimSpace(body.UserID) == u.ID
	if isSelfDisable {
		if allowed, retryAfter := s.Auth.CheckLoginRateLimit(r.Context(), u.Email, clientIP); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
			WriteError(w, http.StatusTooManyRequests, "too many failed MFA verification attempts; please try again shortly")
			return
		}
	}
	if err := s.Auth.DisableTOTP(r.Context(), u, clientIP, body.UserID, body.Code); writeRateLimited(w, err) {
		return
	} else if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetID := u.ID
	if id := strings.TrimSpace(body.UserID); id != "" {
		targetID = id
	}
	updated, getErr := s.Auth.GetUserByID(r.Context(), targetID)
	if getErr != nil && targetID == u.ID {
		fallback := *u
		fallback.TOTPEnabled = false
		updated = &fallback
	}
	WriteJSON(w, http.StatusOK, map[string]any{"totp_enabled": false, "user": updated})
}

// SetupProgress is what an administrator still has to do before anyone can use a new server.
type SetupProgress struct {
	Approver   bool `json:"approver"`   // someone else can approve requests
	Credential bool `json:"credential"` // Sliprail can sign in somewhere
	Target     bool `json:"target"`
	HostKey    bool `json:"host_key"` // people can connect to at least one target
}

// setupProgress returns nil once somebody has connected to a target, for anyone but administrators, and in demo mode.
func (s *Server) setupProgress(ctx context.Context, user *auth.User, targets []pam.Target, sessions int) (*SetupProgress, error) {
	if sessions > 0 || s.Cfg.DemoMode || user.Role != auth.RoleAdmin {
		return nil, nil
	}
	p := SetupProgress{Target: len(targets) > 0}
	for _, t := range targets {
		p.HostKey = p.HostKey || t.Protocol != pam.ProtocolSSH || t.HostKeyFingerprint != "" || !s.Cfg.SSHStrictHostKey
	}
	err := s.Store.DB().QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM users WHERE enabled = 1 AND role IN ('approver', 'admin') AND id != ?),
			EXISTS (SELECT 1 FROM credentials) OR EXISTS (SELECT 1 FROM ssh_ca_keys)`, user.ID).Scan(&p.Approver, &p.Credential)
	return &p, err
}

func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)

	targets, err := s.PAM.ListTargets(ctx)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, err := s.PAM.DashboardCounts(ctx, user)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var tier0Targets int
	for _, t := range targets {
		if t.EAMTier == 0 {
			tier0Targets++
		}
	}

	var chainStatus audit.VerificationResult
	siem := map[string]any{}
	if s.Audit != nil {
		sink := s.Audit.SinkHealth()
		siem = map[string]any{"failing": sink.ConsecutiveFailures > 0, "required": sink.Required, "waiting": sink.WaitingCount}
		chainStatus, err = s.Audit.Status(ctx)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "failed to verify audit chain")
			return
		}
	}
	freezeState, err := s.PAM.GetFreezeState(ctx)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to load emergency freeze state")
		return
	}
	recStorage := s.recordings.get(s.Cfg.RecordingsDir, time.Now())
	var disk map[string]any // only if there is little space
	var paths []string
	for _, folder := range s.dataFolders() {
		paths = append(paths, folder.path)
	}
	if _, free, known := store.LeastSpace(paths...); known && free < store.EnoughSpace {
		disk = map[string]any{"free_bytes": free, "full": free < store.NoSpace}
	}
	setup, err := s.setupProgress(ctx, user, targets, counts.TotalSessions)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to load the setup progress")
		return
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"setup":                   setup,
		"siem":                    siem,
		"disk":                    disk,
		"strict_host_key":         s.Cfg.SSHStrictHostKey,
		"org_name":                s.Cfg.OrgName,
		"data_residency":          s.Cfg.DataResidency,
		"total_targets":           len(targets),
		"tier0_targets":           tier0Targets,
		"pending_requests":        counts.PendingRequests,
		"active_grants":           counts.ActiveGrants,
		"active_sessions":         counts.ActiveSessions,
		"total_sessions":          counts.TotalSessions,
		"recorded_sessions":       counts.RecordedSessions,
		"recording_files_count":   recStorage.FileCount,
		"recording_bytes_used":    recStorage.TotalBytes,
		"max_concurrent_sessions": s.Cfg.MaxConcurrentSessions,
		"max_user_sessions":       s.Cfg.MaxUserSessions,
		"unreviewed_break_glass":  counts.UnreviewedBreakGlass,
		"audit_chain":             chainStatus,
		"freeze":                  freezeState,
	})
}

func (s *Server) handleDashboardAnalytics(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 7
	}
	analytics, err := s.PAM.ComputeAnalytics(r.Context(), auth.UserFromContext(r.Context()), days)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"analytics": analytics})
}

func (s *Server) handleGetFreeze(w http.ResponseWriter, r *http.Request) {
	state, err := s.PAM.GetFreezeState(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"freeze": state})
}

func (s *Server) handleEnableFreeze(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason             string `json:"reason"`
		KillActiveSessions bool   `json:"kill_active_sessions"`
		BlockBreakGlass    bool   `json:"block_break_glass"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	state, killed, err := s.PAM.EnableFreeze(
		r.Context(),
		auth.UserFromContext(r.Context()),
		auth.ClientIP(r),
		body.Reason,
		body.KillActiveSessions,
		body.BlockBreakGlass,
	)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"freeze": state, "sessions_killed": killed})
}

func (s *Server) handleLiftFreeze(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	state, err := s.PAM.LiftFreeze(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), body.Reason)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"freeze": state})
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.PAM.ListTargets(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type listed struct {
		pam.Target
		CanRequest bool `json:"can_request"` // the person who asks for the list is not kept out by allowed_principals
	}
	user, list := auth.UserFromContext(r.Context()), make([]listed, 0, len(targets))
	for _, t := range targets {
		list = append(list, listed{t, pam.IsPrincipalAllowed(t.AllowedPrincipals, user.Email, user.Groups...)})
	}
	WriteJSON(w, http.StatusOK, map[string]any{"targets": list})
}

func (s *Server) handleGetTarget(w http.ResponseWriter, r *http.Request) {
	target, err := s.PAM.GetTarget(r.Context(), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"target": target})
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var in pam.TargetInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	target, err := s.PAM.CreateTarget(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"target": target})
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	var in pam.TargetInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	target, err := s.PAM.UpdateTarget(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"target": target})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	if err := s.PAM.DeleteTarget(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id")); err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleTargetMaintenance(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled            bool   `json:"enabled"`
		KillActiveSessions bool   `json:"kill_active_sessions"`
		Reason             string `json:"reason"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	t, killed, err := s.PAM.SetTargetEnabled(
		r.Context(),
		auth.UserFromContext(r.Context()),
		auth.ClientIP(r),
		r.PathValue("id"),
		body.Enabled,
		body.KillActiveSessions,
		body.Reason,
	)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"target":          t,
		"sessions_killed": killed,
	})
}

func (s *Server) handleExportTargets(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.PAM.ExportTargetsBundle(r.Context(), s.Cfg.OrgName)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="sliprail-targets.json"`)
	WriteJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleImportTargets(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Targets []pam.TargetInput `json:"targets"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	qDry := strings.TrimSpace(r.URL.Query().Get("dry_run"))
	dryRun := strings.EqualFold(qDry, "true") || qDry == "1"

	res, err := s.PAM.ImportTargetsBundle(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), body.Targets, dryRun)
	if err != nil {
		WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"result": res,
		})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.Broker.List(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"credentials": creds})
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request) {
	var in broker.CreateInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	meta, err := s.Broker.Create(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"credential": meta})
}

func (s *Server) handleGenerateSSHKey(w http.ResponseWriter, r *http.Request) {
	var in broker.GenerateSSHKeyInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	generated, err := s.Broker.GenerateSSHKey(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, generated)
}

func (s *Server) handleRotateCredential(w http.ResponseWriter, r *http.Request) {
	var in broker.RotateInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	meta, err := s.Broker.Rotate(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, r.PathValue("id"), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"credential": meta})
}

func (s *Server) handleTestCredential(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	res, err := s.Broker.TestResolve(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFromContext(r.Context())
	force := r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1"
	if err := s.Broker.DeleteWithForce(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, r.PathValue("id"), force); err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleGetSSHCAPublicKey(w http.ResponseWriter, r *http.Request) {
	info, err := s.Broker.GetSSHCAInfo(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ssh_ca": info})
}

func (s *Server) handleListSSHCACertificates(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	certs, err := s.Broker.ListIssuedSSHCerts(r.Context(), limit)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"certificates": certs})
}

func (s *Server) handleListSSHCARevocations(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	spec, count, err := s.Broker.BuildOpenSSHKRLSpec(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if format == "krl-spec" || format == "text" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="sliprail-krl.spec"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Sliprail-Revoked-Count", strconv.Itoa(count))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(spec))
		return
	}
	recs, err := s.Broker.ListRevokedSSHCerts(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"revocations": recs,
		"krl_spec":    spec,
	})
}

func (s *Server) handleRevokeSSHCACert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Serial int64  `json:"serial"`
		KeyID  string `json:"key_id"`
		Reason string `json:"reason"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u := auth.UserFromContext(r.Context())
	rec, err := s.Broker.RevokeSSHCertSerial(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, body.Serial, body.KeyID, body.Reason)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"revocation": rec})
}

func (s *Server) handleInitSSHCA(w http.ResponseWriter, r *http.Request) { s.newSSHCAKey(w, r, false) }

func (s *Server) handleRotateSSHCA(w http.ResponseWriter, r *http.Request) { s.newSSHCAKey(w, r, true) }

func (s *Server) newSSHCAKey(w http.ResponseWriter, r *http.Request, rotate bool) {
	var body struct {
		KeyType string `json:"key_type"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if body.KeyType != "" && body.KeyType != broker.KeyEd25519 && body.KeyType != broker.KeyECDSA {
		WriteError(w, http.StatusBadRequest, "key_type must be ed25519 or ecdsa")
		return
	}
	u := auth.UserFromContext(r.Context())
	info, err := s.Broker.InitOrRotateSSHCA(r.Context(), broker.ActorContext{
		UserID:   u.ID,
		Email:    u.Email,
		Role:     string(u.Role),
		ClientIP: auth.ClientIP(r),
	}, rotate, body.KeyType)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ssh_ca": info})
}

func (s *Server) handleListRequests(w http.ResponseWriter, r *http.Request) {
	// Opportunistically expire stale grants before listing so statuses stay accurate.
	_, _, _ = s.PAM.ExpireStaleGrants(r.Context())
	q := r.URL.Query()
	limit, search, err := parseListQuery(q)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	status, err := choice(q, "status", requestStatuses)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	reqs, err := s.PAM.FindRequests(r.Context(), auth.UserFromContext(r.Context()), pam.RequestFilter{
		Status: status, EmergencyOnly: isTrue(q.Get("emergency")), Search: search,
		Limit: limit + 1, WithApprovals: true, NeedsActionFirst: true,
	})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	reqs, more := firstOf(reqs, limit)
	WriteJSON(w, http.StatusOK, map[string]any{"requests": reqs, "more": more})
}

func (s *Server) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	var in pam.CreateRequestInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, err := s.PAM.CreateRequest(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"request": req})
}

func (s *Server) handleInvokeBreakGlass(w http.ResponseWriter, r *http.Request) {
	var in pam.CreateRequestInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, err := s.PAM.InvokeBreakGlass(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"request": req})
}

func (s *Server) handleReviewBreakGlass(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note string `json:"note"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, err := s.PAM.ReviewBreakGlass(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Note)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (s *Server) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	req, err := s.PAM.GetRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	if user.Role == auth.RoleOperator && req.RequesterID != user.ID {
		WriteError(w, http.StatusForbidden, "cannot view another operator's access request")
		return
	}
	req.CanDecide = s.PAM.CanDecide(user, req)
	WriteJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (s *Server) handleApproveRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note string `json:"note"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, err := s.PAM.ApproveRequest(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Note)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (s *Server) handleDenyRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note string `json:"note"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, err := s.PAM.DenyRequest(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Note)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (s *Server) handleBulkRequestDecision(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs      []string `json:"ids"`
		Decision string   `json:"decision"`
		Note     string   `json:"note"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(body.Decision))
	if decision != "approve" && decision != "deny" {
		WriteError(w, http.StatusBadRequest, "decision must be 'approve' or 'deny'")
		return
	}
	if len(body.IDs) == 0 {
		WriteError(w, http.StatusBadRequest, "ids must contain at least one request ID")
		return
	}
	if len(body.IDs) > 50 {
		WriteError(w, http.StatusBadRequest, "bulk decision supports at most 50 requests per call")
		return
	}

	uniqueIDs := make([]string, 0, len(body.IDs))
	seen := make(map[string]struct{}, len(body.IDs))
	for _, rawID := range body.IDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}
	if len(uniqueIDs) == 0 {
		WriteError(w, http.StatusBadRequest, "ids must contain at least one non-empty request ID")
		return
	}

	actor := auth.UserFromContext(r.Context())
	clientIP := auth.ClientIP(r)

	type bulkFailure struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	succeeded := make([]pam.AccessRequest, 0, len(uniqueIDs))
	failed := make([]bulkFailure, 0)

	for _, id := range uniqueIDs {
		var (
			req pam.AccessRequest
			err error
		)
		if decision == "approve" {
			req, err = s.PAM.ApproveRequest(r.Context(), actor, clientIP, id, body.Note)
		} else {
			req, err = s.PAM.DenyRequest(r.Context(), actor, clientIP, id, body.Note)
		}
		if err != nil {
			failed = append(failed, bulkFailure{ID: id, Error: err.Error()})
			continue
		}
		succeeded = append(succeeded, req)
	}

	WriteJSON(w, http.StatusOK, map[string]any{
		"decision":  decision,
		"succeeded": succeeded,
		"failed":    failed,
	})
}

func (s *Server) handleCancelRequest(w http.ResponseWriter, r *http.Request) {
	req, err := s.PAM.CancelRequest(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req})
}

func (s *Server) handleRevokeRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, killed, err := s.PAM.RevokeGrant(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Reason)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req, "sessions_killed": killed})
}

func (s *Server) handleExtendRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AddMinutes int    `json:"add_minutes"`
		Note       string `json:"note"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req, extended, err := s.PAM.ExtendGrant(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.AddMinutes, body.Note)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"request": req, "sessions_extended": extended})
}

func (s *Server) handleIssueCLITicket(w http.ResponseWriter, r *http.Request) {
	ticket, err := s.PAM.IssueCLITicket(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ticket": ticket})
}

// handleVerifyCLITicket introspects a signed Kubernetes/Cloud CLI JIT ticket for external webhook brokers
// (authenticated via X-Sliprail-Gateway-Secret) or admin/approver/auditor sessions.
func (s *Server) handleVerifyCLITicket(w http.ResponseWriter, r *http.Request) {
	authorised := false
	if secret := strings.TrimSpace(s.Cfg.RDPGatewaySecret); secret != "" {
		presented := strings.TrimSpace(r.Header.Get("X-Sliprail-Gateway-Secret"))
		if presented != "" {
			if subtle.ConstantTimeCompare([]byte(presented), []byte(secret)) == 1 {
				authorised = true
			} else {
				if s.Audit != nil {
					s.Audit.RecordOften(r.Context(), "", "addresses", auth.ClientIP(r), audit.Entry{
						Action:   "cli.ticket_verify_denied",
						Outcome:  "denied",
						Severity: "high",
						ClientIP: auth.ClientIP(r),
						Reason:   "invalid_gateway_secret",
					})
				}
				WriteError(w, http.StatusUnauthorized, "invalid gateway secret")
				return
			}
		}
	}
	if !authorised {
		rawToken := auth.ExtractSessionToken(r)
		if rawToken == "" {
			WriteError(w, http.StatusUnauthorized, "authentication required for CLI ticket verification")
			return
		}
		user, err := s.Auth.AuthenticateSession(r.Context(), rawToken)
		if err != nil {
			WriteError(w, http.StatusUnauthorized, "authentication required for CLI ticket verification")
			return
		}
		if !user.HasAnyRole(auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor) {
			WriteError(w, http.StatusForbidden, "admin, approver, or auditor role required for CLI ticket verification")
			return
		}
	}

	var body pam.CLITicketVerifyInput
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res := s.PAM.VerifyCLITicket(r.Context(), body, auth.ClientIP(r))
	if !res.Valid {
		WriteJSON(w, http.StatusForbidden, map[string]any{
			"verification": res,
			"error":        res.Reason,
		})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"verification": res})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	_, _, _ = s.PAM.ExpireStaleGrants(r.Context())
	q := r.URL.Query()
	limit, search, err := parseListQuery(q)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	status, protocol, err := sessionChoices(q)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	sessions, err := s.PAM.FindSessions(r.Context(), auth.UserFromContext(r.Context()), pam.SessionFilter{
		Status: status, Protocol: protocol, AlertsOnly: isTrue(q.Get("alerts")), Search: search,
		Limit: limit + 1, ActiveFirst: true, NoReasons: isToken(auth.UserFromContext(r.Context())),
	})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sessions, more := firstOf(sessions, limit)
	WriteJSON(w, http.StatusOK, map[string]any{"sessions": sessions, "more": more})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	ses, err := s.PAM.GetSession(r.Context(), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	if user.Role == auth.RoleOperator && ses.UserID != user.ID {
		WriteError(w, http.StatusForbidden, "cannot view another operator's session")
		return
	}
	if isToken(user) {
		ses.Reason, ses.TicketRef = "", ""
		WriteJSON(w, http.StatusOK, map[string]any{"session": ses})
		return
	}
	out := map[string]any{"session": ses}
	if grant, err := s.PAM.GetRequest(r.Context(), ses.GrantID); err == nil {
		out["access"] = accessOf(grant)
	}
	WriteJSON(w, http.StatusOK, out)
}

// isToken reports whether the caller is an API token. One that may read sessions sees who connected to what, but not why
// they asked for access.
func isToken(user *auth.User) bool { return user != nil && user.AuthProvider == "api_token" }

// sessionAccess says why someone had access in a session, and who allowed it.
type sessionAccess struct {
	Reason          string           `json:"reason"`
	TicketRef       string           `json:"ticket_ref,omitempty"`
	DurationMinutes int              `json:"duration_minutes"`
	Approvals       []accessDecision `json:"approvals"`
	Emergency       bool             `json:"emergency"`        // nobody had to approve it
	Review          *accessDecision  `json:"review,omitempty"` // of emergency access
}

type accessDecision struct {
	By   string `json:"by"`
	At   string `json:"at"`
	Note string `json:"note,omitempty"`
}

func accessOf(grant pam.AccessRequest) sessionAccess {
	out := sessionAccess{Reason: grant.Reason, TicketRef: grant.TicketRef, DurationMinutes: grant.DurationMinutes, Emergency: grant.IsBreakGlass, Approvals: []accessDecision{}}
	for _, a := range grant.Approvals {
		out.Approvals = append(out.Approvals, accessDecision{By: a.ReviewerEmail, At: a.ApprovedAt, Note: a.Note})
	}
	if grant.BreakGlassReviewedAt != "" {
		out.Review = &accessDecision{By: grant.BreakGlassReviewedBy, At: grant.BreakGlassReviewedAt, Note: grant.BreakGlassReviewNote}
	}
	return out
}

func (s *Server) handleListSessionCommands(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	ses, err := s.PAM.GetSession(r.Context(), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	if user.Role == auth.RoleOperator && ses.UserID != user.ID {
		WriteError(w, http.StatusForbidden, "cannot view another operator's session commands")
		return
	}
	cmds, err := s.PAM.ListSessionCommands(r.Context(), ses.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"commands": cmds})
}

func (s *Server) handleListSessionNotes(w http.ResponseWriter, r *http.Request) {
	ses, err := s.PAM.GetSession(r.Context(), r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	notes, err := s.PAM.ListSessionNotes(r.Context(), ses.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

func (s *Server) handleAddSessionNote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Note string `json:"note"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	note, err := s.PAM.AddSessionNote(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Note)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"note": note})
}

func (s *Server) handleKillSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := DecodeOptionalJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ses, err := s.PAM.KillSession(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Reason)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"session": ses})
}

func (s *Server) handleSearchCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	queryText := strings.TrimSpace(q.Get("q"))
	userFilter := strings.TrimSpace(q.Get("user"))
	if utf8.RuneCountInString(queryText) > 200 {
		WriteError(w, http.StatusBadRequest, "search query q cannot exceed 200 characters")
		return
	}
	if utf8.RuneCountInString(userFilter) > 128 {
		WriteError(w, http.StatusBadRequest, "user filter cannot exceed 128 characters")
		return
	}
	limit := parseListLimit(q, 100)
	results, err := s.PAM.SearchCommands(r.Context(), queryText, userFilter, isTrue(q.Get("flagged")), limit+1)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	results, more := firstOf(results, limit)
	WriteJSON(w, http.StatusOK, map[string]any{"results": results, "more": more})
}

func (s *Server) handleListCommandPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.PAM.ListCommandPolicies(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"policies": policies})
}

func (s *Server) handleExportCommandPolicies(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.PAM.ExportCommandPoliciesBundle(r.Context(), s.Cfg.OrgName)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="sliprail-command-policies.json"`)
	}
	WriteJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleImportCommandPolicies(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Policies []pam.CommandPolicyImportItem `json:"policies"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	dryRun := strings.EqualFold(r.URL.Query().Get("dry_run"), "true") || r.URL.Query().Get("dry_run") == "1"
	res, err := s.PAM.ImportCommandPoliciesBundle(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), body.Policies, dryRun)
	if err != nil {
		WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"result": res,
		})
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (s *Server) handleCreateCommandPolicy(w http.ResponseWriter, r *http.Request) {
	var in pam.CreateCommandPolicyInput
	if err := DecodeJSON(r, &in); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	p, err := s.PAM.CreateCommandPolicy(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), in)
	if err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"policy": p})
}

func (s *Server) handleDeleteCommandPolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.PAM.DeleteCommandPolicy(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id")); err != nil {
		mapDomainError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteError(w, http.StatusServiceUnavailable, "audit logger unavailable")
		return
	}
	filter, err := parseAuditFilter(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	events, more, err := s.Audit.QueryPage(r.Context(), filter, false)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"events": events, "more": more})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteError(w, http.StatusServiceUnavailable, "audit logger unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())
	res, err := s.Audit.VerifyChain(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	outcome := "success"
	severity := "info"
	if !res.Valid {
		outcome = "failed"
		severity = "critical"
	}
	_, _ = s.Audit.Record(r.Context(), audit.Entry{
		Action:     "audit.verified",
		Outcome:    outcome,
		Severity:   severity,
		ActorID:    user.ID,
		ActorEmail: user.Email,
		ActorRole:  string(user.Role),
		ClientIP:   auth.ClientIP(r),
		Details: map[string]any{
			"valid":        res.Valid,
			"total_events": res.TotalEvents,
			"head_hash":    res.HeadHash,
		},
	})
	WriteJSON(w, http.StatusOK, map[string]any{"verification": res})
}

func (s *Server) handleAuditCheckpoint(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteError(w, http.StatusServiceUnavailable, "audit logger unavailable")
		return
	}
	cp, err := s.Audit.GenerateCheckpoint(r.Context(), s.Cfg.OrgName, s.Cfg.DataResidency)
	if err != nil {
		WriteError(w, http.StatusConflict, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sliprail-audit-checkpoint-seq%d.json"`, cp.LastSeq))
	}
	WriteJSON(w, http.StatusOK, cp)
}

// tempDirBeside returns the folder of the database, or the usual one for a database in memory.
func tempDirBeside(dbPath string) string {
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
		return ""
	}
	return filepath.Dir(dbPath)
}

// maxArchives is how many archives can exist at once. Each takes space on the disk of the database, and without space Sliprail cannot log.
const maxArchives = 2

// sendOrGiveUp sends a file, and gives up when the other side takes less than 1 MiB in the time it is allowed.
func sendOrGiveUp(w http.ResponseWriter, file io.Reader, allowed time.Duration) {
	conn := http.NewResponseController(w)
	defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	for {
		_ = conn.SetWriteDeadline(time.Now().Add(allowed))
		if _, err := io.CopyN(w, file, 1<<20); err != nil {
			return
		}
	}
}

func (s *Server) handleAuditArchive(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteError(w, http.StatusServiceUnavailable, "audit logger unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())
	sinceRaw := strings.TrimSpace(r.URL.Query().Get("since"))
	untilRaw := strings.TrimSpace(r.URL.Query().Get("until"))
	defer s.archives.Add(-1)
	if s.archives.Add(1) > maxArchives {
		WriteError(w, http.StatusTooManyRequests, "other archives are being made or downloaded. Try again when they are done")
		return
	}
	// It can be large, and only at its end is it clear whether the log is intact. So it goes to a file first. That is beside the database,
	// because /tmp can be in memory.
	file, err := os.CreateTemp(tempDirBeside(s.Cfg.DBPath), ".sliprail-archive-*")
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "the archive could not be written. Check the free space of the disk with the database")
		return
	}
	defer file.Close()
	_ = os.Remove(file.Name()) // it stays until it is closed, and does not stay behind if the server is killed
	cp, winSummary, err := s.Audit.WriteSignedAuditArchive(r.Context(), file, s.Cfg.OrgName, s.Cfg.DataResidency, sinceRaw, untilRaw)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidArchiveWindow) {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		WriteError(w, http.StatusConflict, err.Error())
		return
	}
	details := map[string]any{
		"checkpoint_seq":    cp.LastSeq,
		"checkpoint_sha256": cp.CheckpointSHA256,
		"total_events":      cp.TotalEvents,
	}
	if winSummary != nil {
		details["window_since"] = winSummary.Since
		details["window_until"] = winSummary.Until
		details["window_events"] = winSummary.MatchedEvents
		w.Header().Set("X-Sliprail-Archive-Window-Events", strconv.Itoa(winSummary.MatchedEvents))
	}
	_, _ = s.Audit.Record(r.Context(), audit.Entry{
		Action:     "audit.archive_exported",
		Outcome:    "success",
		ActorID:    user.ID,
		ActorEmail: user.Email,
		ActorRole:  string(user.Role),
		ClientIP:   auth.ClientIP(r),
		Details:    details,
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sliprail-audit-archive-seq%d.zip"`, cp.LastSeq))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Sliprail-Checkpoint-Seq", strconv.FormatInt(cp.LastSeq, 10))
	w.Header().Set("X-Sliprail-Checkpoint-SHA256", cp.CheckpointSHA256)
	size, err := file.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "the archive could not be read")
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10)) // not in parts, because the next archive is another one
	w.WriteHeader(http.StatusOK)
	sendOrGiveUp(w, file, 2*time.Minute)
}

func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	if s.Audit == nil {
		WriteError(w, http.StatusServiceUnavailable, "audit logger unavailable")
		return
	}
	user := auth.UserFromContext(r.Context())
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "jsonl"
	}
	var contentType, disposition string
	switch format {
	case "jsonl", "json":
		contentType = "application/x-ndjson; charset=utf-8"
		disposition = `attachment; filename="sliprail-audit.jsonl"`
	case "cef":
		contentType = "text/plain; charset=utf-8"
		disposition = `attachment; filename="sliprail-audit.cef"`
	case "csv":
		contentType = "text/csv; charset=utf-8"
		disposition = `attachment; filename="sliprail-audit.csv"`
	default:
		WriteError(w, http.StatusBadRequest, "unsupported export format (expected jsonl, cef, or csv)")
		return
	}

	filter, err := parseAuditFilter(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if filter.Limit <= 0 {
		filter.Limit = 5000
	} else if filter.Limit > 10000 {
		filter.Limit = 10000
	}
	events, truncated, err := s.Audit.QueryPage(r.Context(), filter, true)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Buffer the export completely before writing HTTP headers so encoding errors never produce truncated output.
	var buf bytes.Buffer
	switch format {
	case "jsonl", "json":
		err = audit.ExportJSONL(&buf, events)
	case "cef":
		err = audit.ExportCEF(&buf, events)
	case "csv":
		err = audit.ExportCSV(&buf, events)
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to encode audit export: "+err.Error())
		return
	}

	_, _ = s.Audit.Record(r.Context(), audit.Entry{
		Action:     "audit.exported",
		Outcome:    "success",
		ActorID:    user.ID,
		ActorEmail: user.Email,
		ActorRole:  string(user.Role),
		ClientIP:   auth.ClientIP(r),
		Details: map[string]any{
			"format":      format,
			"event_count": len(events),
			"limit":       filter.Limit,
			"truncated":   truncated,
		},
	})

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Sliprail-Export-Count", strconv.Itoa(len(events)))
	w.Header().Set("X-Sliprail-Truncated", strconv.FormatBool(truncated))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Auth.ListUsers(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email       string    `json:"email"`
		DisplayName string    `json:"display_name"`
		Role        auth.Role `json:"role"`
		Password    string    `json:"password"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.Auth.CreateLocalUser(r.Context(), body.Email, body.DisplayName, body.Role, body.Password)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := auth.UserFromContext(r.Context())
	if s.Audit != nil {
		_, _ = s.Audit.Record(r.Context(), audit.Entry{
			Action:     "user.created",
			Outcome:    "success",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"new_user_email": u.Email,
				"new_user_role":  string(u.Role),
			},
		})
	}
	WriteJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role    *auth.Role `json:"role,omitempty"`
		Enabled *bool      `json:"enabled,omitempty"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	u, err := s.Auth.UpdateUser(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Role, body.Enabled)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	n, err := s.Auth.RevokeUserSessions(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"sessions_revoked": n})
}

func (s *Server) handleResetUserPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	revoked, err := s.Auth.ResetLocalPassword(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"), body.Password)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{
		"password_reset":   true,
		"sessions_revoked": revoked,
	})
}

func (s *Server) handleUnlockUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.Auth.UnlockUser(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id"))
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"user": u, "unlocked": true})
}

func (s *Server) handleListAccessReviews(w http.ResponseWriter, r *http.Request) {
	report, err := s.Auth.ReviewAccess(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, report)
}

func (s *Server) handleRevalidateAccess(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UserIDs []string `json:"user_ids"`
		Note    string   `json:"note"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	users, err := s.Auth.RevalidateAccess(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), body.UserIDs, body.Note)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.Auth.ListAPITokens(r.Context())
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string   `json:"name"`
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := DecodeJSON(r, &body); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	tok, rawSecret, err := s.Auth.CreateAPIToken(
		r.Context(),
		auth.UserFromContext(r.Context()),
		auth.ClientIP(r),
		body.Name,
		body.Scopes,
		body.ExpiresInDays,
	)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]any{
		"token":        tok,
		"bearer_token": rawSecret,
	})
}

func (s *Server) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	if err := s.Auth.RevokeAPIToken(r.Context(), auth.UserFromContext(r.Context()), auth.ClientIP(r), r.PathValue("id")); err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	WriteJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func parseAuditTimeBound(name, raw string, endOfDay bool) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, nil
	}
	if d, ok := store.ParseDay(s, endOfDay); ok {
		return d, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid %s timestamp %q (expected RFC3339 or YYYY-MM-DD)", name, raw)
}

func parseAuditFilter(r *http.Request) (audit.QueryFilter, error) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	since, err := parseAuditTimeBound("since", q.Get("since"), false)
	if err != nil {
		return audit.QueryFilter{}, err
	}
	until, err := parseAuditTimeBound("until", q.Get("until"), true)
	if err != nil {
		return audit.QueryFilter{}, err
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		return audit.QueryFilter{}, fmt.Errorf("invalid audit time window: until (%s) must not be before since (%s)", q.Get("until"), q.Get("since"))
	}
	action := strings.TrimSpace(q.Get("action"))
	actor := strings.TrimSpace(q.Get("actor"))
	outcome, err := choice(q, "outcome", audit.Outcomes)
	if err != nil {
		return audit.QueryFilter{}, err
	}
	severity, err := choice(q, "severity", audit.Severities)
	if err != nil {
		return audit.QueryFilter{}, err
	}
	search := strings.TrimSpace(q.Get("q"))
	sessionID := strings.TrimSpace(q.Get("session_id"))
	grantID := strings.TrimSpace(q.Get("grant_id"))
	if utf8.RuneCountInString(search) > 200 {
		return audit.QueryFilter{}, errors.New("audit search query q cannot exceed 200 characters")
	}
	if utf8.RuneCountInString(action) > 128 || utf8.RuneCountInString(actor) > 254 ||
		utf8.RuneCountInString(sessionID) > 128 || utf8.RuneCountInString(grantID) > 128 {
		return audit.QueryFilter{}, errors.New("audit filter parameter exceeds maximum permitted length")
	}
	return audit.QueryFilter{
		Action:    action,
		Actor:     actor,
		Outcome:   outcome,
		Severity:  severity,
		Search:    search,
		SessionID: sessionID,
		GrantID:   grantID,
		Since:     since,
		Until:     until,
		Limit:     limit,
		Offset:    offset,
	}, nil
}
