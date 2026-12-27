package sshproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// wsClientMessage represents browser -> gateway WebSocket messages.
type wsClientMessage struct {
	Type string `json:"type"` // input | resize | ping
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

// wsServerMessage represents gateway -> browser WebSocket messages.
type wsServerMessage struct {
	Type               string `json:"type"` // status | session | spectator_meta | output | resize | terminated | error | pong
	Data               string `json:"data,omitempty"`
	Message            string `json:"message,omitempty"`
	SessionID          string `json:"session_id,omitempty"`
	TargetName         string `json:"target_name,omitempty"`
	Operator           string `json:"operator,omitempty"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	Status             string `json:"status,omitempty"`
	Reason             string `json:"reason,omitempty"`
	Cols               int    `json:"cols,omitempty"`
	Rows               int    `json:"rows,omitempty"`
}

// Gateway brokers WebSocket browser terminals and optional native OpenSSH bastion connections
// to real upstream SSH servers with full session recording.
type Gateway struct {
	connectionTests       map[pam.Protocol]ConnectionTest // for targets other than SSH
	cfg                   *config.Config
	audit                 *audit.Logger
	broker                *broker.Broker
	pam                   *pam.Service
	registry              *SessionRegistry
	bastionMu             sync.Mutex
	bastionTickets        map[string]*pendingBastionTicket
	bastionLimiter        *auth.LoginRateLimiter
	bastionAddr           string
	bastionFingerprint    string
	bastionPublicKey      string
	bastionMaxConns       int
	bastionChannelTimeout time.Duration
}

// NewGateway creates a new SSH proxy gateway bound to the shared live SessionRegistry.
func NewGateway(cfg *config.Config, auditLog *audit.Logger, credBroker *broker.Broker, pamSvc *pam.Service, registry *SessionRegistry) *Gateway {
	return &Gateway{
		cfg:            cfg,
		audit:          auditLog,
		broker:         credBroker,
		pam:            pamSvc,
		registry:       registry,
		bastionTickets: make(map[string]*pendingBastionTicket),
		bastionLimiter: auth.NewLoginRateLimiter(10, 5*time.Minute),
		bastionAddr:    strings.TrimSpace(cfg.SSHListenAddr),
	}
}

// SetBastionRateLimit overrides the native SSH bastion per-IP auth-failure rate limiter.
func (g *Gateway) SetBastionRateLimit(maxFailures int, window time.Duration) {
	g.bastionMu.Lock()
	defer g.bastionMu.Unlock()
	g.bastionLimiter = auth.NewLoginRateLimiter(maxFailures, window)
}

// EffectiveIdleTimeout computes the ISM-0428 idle timeout for an SSH session using
// strictest-wins semantics: if a target sets idle_timeout_minutes > 0, the effective timeout
// is the shorter of the global SLIPRAIL_SSH_IDLE_TIMEOUT and the per-target override.
func EffectiveIdleTimeout(global time.Duration, targetMinutes int) time.Duration {
	if targetMinutes <= 0 {
		return global
	}
	override := time.Duration(targetMinutes) * time.Minute
	if global <= 0 || override < global {
		return override
	}
	return global
}

// sanitiseTerminalText strips ANSI/CSI/OSC escape sequences and unsafe C0/C1 control characters
// (preserving newline and tab) so configured banners or target names cannot inject terminal control codes.
func sanitiseTerminalText(s string) string {
	stripped := StripANSI(s)
	var b strings.Builder
	b.Grow(len(stripped))
	for _, r := range stripped {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f && (r < 0x80 || r > 0x9f)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// formattedSessionBanner formats the configured ISM-0408 authorised-use and recording notice
// for terminal display and asciicast recording, returning "" when banners are disabled.
func (g *Gateway) formattedSessionBanner(targetName, grantID string) string {
	raw := strings.TrimSpace(sanitiseTerminalText(g.cfg.SessionBanner))
	if raw == "" {
		return ""
	}
	safeTarget := strings.TrimSpace(sanitiseTerminalText(targetName))
	safeGrant := strings.TrimSpace(sanitiseTerminalText(grantID))
	normalised := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", "\r\n")
	return fmt.Sprintf("\r\n\x1b[1;33m[SLIPRAIL NOTICE]\x1b[0m %s\r\n\x1b[2mTarget %s, request %s\x1b[0m\r\n\r\n", normalised, safeTarget, safeGrant)
}

// formatTerminationBanner tells an operator who ended the session, and why. Sliprail itself is not a person, so it is not named.
func formatTerminationBanner(actorEmail, reason string) string {
	who := "This session was ended."
	if actor := strings.TrimSpace(sanitiseTerminalText(actorEmail)); actor != "" && !strings.HasPrefix(actor, "system:") {
		who = actor + " ended this session:"
	}
	return fmt.Sprintf("\r\n\x1b[1;31m[SLIPRAIL] %s %s\x1b[0m\r\n", who, strings.TrimSpace(sanitiseTerminalText(reason)))
}

func formatExtensionBanner(newExpStr, actorEmail, reason string) string {
	safeExp := strings.TrimSpace(sanitiseTerminalText(newExpStr))
	if t, err := store.ParseTime(newExpStr); err == nil {
		safeExp = t.In(store.ReportZone).Format("2 Jan 2006 15:04 MST")
	}
	safeActor := strings.TrimSpace(sanitiseTerminalText(actorEmail))
	safeReason := strings.TrimSpace(sanitiseTerminalText(reason))
	return fmt.Sprintf("\r\n\x1b[1;36m[SLIPRAIL] Access extended until %s by %s (%s)\x1b[0m\r\n", safeExp, safeActor, safeReason)
}

// validateWebSocketOriginScheme blocks cross-site (Fetch Metadata) and HTTPS-to-HTTP origin
// scheme downgrades on WebSocket upgrades (coder/websocket OriginPatterns validates host only).
func (g *Gateway) validateWebSocketOriginScheme(r *http.Request) error {
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return errors.New("cross-site WebSocket upgrade rejected")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("invalid WebSocket Origin header")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported WebSocket Origin scheme %q", u.Scheme)
	}
	requireHTTPS := r.TLS != nil ||
		strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") ||
		(!g.cfg.DemoMode && strings.HasPrefix(strings.ToLower(strings.TrimSpace(g.cfg.BaseURL)), "https://"))
	if requireHTTPS && scheme != "https" {
		return errors.New("WebSocket Origin must use https when serving over TLS")
	}
	return nil
}

// RegisterRoutes attaches the WebSocket SSH gateway, native SSH bastion ticket issuer, live spectator shadow mode, host-key probe, forensic evidence bundle, and recording playback routes to the API server.
func (g *Gateway) RegisterRoutes(mux *http.ServeMux, srv *api.Server) {
	mux.Handle("GET /api/v1/sessions/connect/ssh", srv.RequireAuth(g.handleSSHWebSocket))
	mux.Handle("GET /api/v1/sessions/search-transcripts", srv.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, g.handleSearchTranscripts))
	mux.Handle("POST /api/v1/sessions/verify-recordings", srv.RequireRoles([]auth.Role{auth.RoleAuditor, auth.RoleAdmin}, g.handleVerifyAllRecordings))
	mux.Handle("POST /api/v1/requests/{id}/ssh-bastion-ticket", srv.RequireAuth(g.handleIssueBastionTicket))
	mux.Handle("GET /api/v1/sessions/{id}/watch", srv.RequireRoles(watchRoles, func(w http.ResponseWriter, r *http.Request) { g.handleWatchSession(w, r, srv.Auth) }))
	mux.Handle("GET /api/v1/sessions/{id}/recording", srv.RequireAuth(g.handleGetRecording))
	mux.Handle("GET /api/v1/sessions/{id}/transcript", srv.RequireAuth(g.handleGetTranscript))
	mux.Handle("GET /api/v1/sessions/{id}/evidence-bundle", srv.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, g.handleDownloadEvidenceBundle))
	mux.Handle("POST /api/v1/targets/health-check", srv.RequireRoles([]auth.Role{auth.RoleAdmin}, g.handleFleetHealthCheck))
	mux.Handle("POST /api/v1/targets/{id}/probe-host-key", srv.RequireRoles([]auth.Role{auth.RoleAdmin}, g.handleProbeTargetHostKey))
	mux.Handle("POST /api/v1/targets/{id}/test-connection", srv.RequireRoles([]auth.Role{auth.RoleAdmin}, g.handleTestTargetConnection))
	mux.Handle("POST /api/v1/policies/commands/test", srv.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, g.handleTestCommandPolicy))
}

// refuse explains to a browser or another client why a session cannot start.
func (g *Gateway) refuse(w http.ResponseWriter, r *http.Request, status int, message string) {
	frame, err := json.Marshal(wsServerMessage{Type: "error", Message: message})
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, message)
		return
	}
	api.RefuseConnection(w, r, status, message, &websocket.AcceptOptions{OriginPatterns: g.allowedOriginPatterns(r)}, string(frame))
}

// explainSSHError says in plain words why Sliprail could not sign in to a target. The audit log has the original error.
func explainSSHError(err error, target pam.Target) string {
	text := err.Error()
	switch {
	case strings.Contains(text, "host key mismatch"):
		return "The host key of " + target.Name + " is not the one that was saved for it. The server may have been rebuilt, or someone may be pretending to be it. Ask an administrator to check before you try again."
	case strings.Contains(text, "unable to authenticate") && target.UseSSHCA:
		return target.Name + " did not accept the certificate of Sliprail. Ask an administrator to check that it trusts Sliprail's certificate authority, and that the user name exists there."
	case strings.Contains(text, "unable to authenticate"):
		return target.Name + " did not accept the stored credential. Ask an administrator to test it under Credentials."
	}
	var problem net.Error
	if errors.As(err, &problem) {
		why := "it did not answer"
		switch {
		case strings.Contains(text, "connection refused"):
			why = "nothing listens on that port"
		case strings.Contains(text, "no such host"):
			why = "no server has that name"
		case strings.Contains(text, "no route to host"), strings.Contains(text, "network is unreachable"):
			why = "there is no network path to it"
		}
		return fmt.Sprintf("Sliprail could not reach %s at %s: %s.", target.Name, net.JoinHostPort(target.Hostname, strconv.Itoa(target.Port)), why)
	}
	return "The SSH connection to " + target.Name + " failed: " + text
}

func explainCredentialError(err error) string {
	if errors.Is(err, broker.ErrHostNotAllowed) {
		return "The credential for this target may not be used for this host. Ask an administrator to check it."
	}
	return "Sliprail could not read the credential for this target. Ask an administrator to test it under Credentials."
}

func (g *Gateway) handleSSHWebSocket(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)
	if err := g.validateWebSocketOriginScheme(r); err != nil {
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}

	grantID := strings.TrimSpace(r.URL.Query().Get("grant_id"))
	if grantID == "" {
		g.refuse(w, r, http.StatusBadRequest, "grant_id query parameter is required")
		return
	}

	grant, target, err := g.pam.ValidateActiveGrant(ctx, grantID, user.ID)
	if err != nil {
		if errors.Is(err, pam.ErrSystemFrozen) {
			g.refuse(w, r, http.StatusLocked, err.Error())
			return
		}
		g.refuse(w, r, http.StatusForbidden, err.Error())
		return
	}
	if err := g.pam.ValidateSourceIP(ctx, target, user, grant.ID, clientIP); err != nil {
		g.refuse(w, r, http.StatusForbidden, err.Error())
		return
	}
	if target.Protocol != pam.ProtocolSSH {
		g.refuse(w, r, http.StatusBadRequest, "target protocol is not ssh")
		return
	}
	if !target.UseSSHCA && target.CredentialID == "" {
		g.refuse(w, r, http.StatusBadRequest, target.Name+" cannot be used yet, because it has no credential. Ask an administrator to edit it under Targets.")
		return
	}
	if g.cfg.SSHStrictHostKey && strings.TrimSpace(target.HostKeyFingerprint) == "" {
		if g.audit != nil {
			_, _ = g.audit.Record(ctx, audit.Entry{
				Action:     "session.host_key_unpinned_refused",
				Outcome:    "refused",
				Severity:   "high",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				GrantID:    grant.ID,
				ClientIP:   clientIP,
				Reason:     "SSH strict host key pinning enabled (SLIPRAIL_SSH_STRICT_HOST_KEY=true) and target lacks pinned SHA-256 fingerprint",
			})
		}
		g.refuse(w, r, http.StatusForbidden, target.Name+" cannot be used yet, because its host key is not saved. Ask an administrator to edit it under Targets.")
		return
	}

	if g.cfg.AuditSinkRequired && g.audit != nil && g.audit.IsSinkDegraded() {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "session.refused",
			Outcome:    "refused",
			Severity:   "high",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    grant.ID,
			ClientIP:   clientIP,
			Reason:     "audit_sink_degraded",
		})
		g.refuse(w, r, http.StatusServiceUnavailable, "Nobody can start a session now, because the audit log does not reach the SIEM. Ask an administrator.")
		return
	}

	cols := parseBoundedInt(r.URL.Query().Get("cols"), 120, 40, 300)
	rows := parseBoundedInt(r.URL.Query().Get("rows"), 34, 12, 120)

	sessionID := uuid.NewString()
	if conflict, ok := g.registry.TryAcquireSessionSlot(LiveSessionMeta{
		SessionID:  sessionID,
		GrantID:    grant.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		UserEmail:  user.Email,
		ExpiresAt:  grant.ExpiresAt,
	}, target.ExclusiveSession, g.cfg.MaxConcurrentSessions, g.cfg.MaxUserSessions); !ok {
		if conflict.Kind == SlotConflictExclusiveTarget {
			if g.audit != nil {
				_, _ = g.audit.Record(ctx, audit.Entry{
					Action:     "session.exclusive_conflict",
					Outcome:    "refused",
					Severity:   "medium",
					ActorID:    user.ID,
					ActorEmail: user.Email,
					ActorRole:  string(user.Role),
					TargetID:   target.ID,
					TargetName: target.Name,
					GrantID:    grant.ID,
					ClientIP:   clientIP,
					Reason:     "Target enforces exclusive single-operator session lock",
					Details: map[string]any{
						"existing_session_id": conflict.Holder.SessionID,
						"existing_operator":   conflict.Holder.UserEmail,
					},
				})
			}
			g.refuse(w, r, http.StatusConflict, fmt.Sprintf("%s allows one session at a time, and %s is using it now.", target.Name, conflict.Holder.UserEmail))
			return
		}
		if g.audit != nil {
			_, _ = g.audit.Record(ctx, audit.Entry{
				Action:     "session.capacity_refused",
				Outcome:    "refused",
				Severity:   "medium",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				GrantID:    grant.ID,
				ClientIP:   clientIP,
				Reason:     fmt.Sprintf("Concurrent session guardrail reached (%s: %d/%d)", conflict.Kind, conflict.CurrentCount, conflict.Limit),
				Details: map[string]any{
					"limit_kind":    string(conflict.Kind),
					"current_count": conflict.CurrentCount,
					"limit":         conflict.Limit,
				},
			})
		}
		if conflict.Kind == SlotConflictUserLimit {
			g.refuse(w, r, http.StatusTooManyRequests, fmt.Sprintf("You have %d open sessions, and the limit is %d. End one before you open another.", conflict.CurrentCount, conflict.Limit))
		} else {
			g.refuse(w, r, http.StatusTooManyRequests, fmt.Sprintf("All %d sessions that this server allows are in use. Try again when one has ended.", conflict.Limit))
		}
		return
	}
	defer g.registry.ReleaseSessionSlot(target.ID, sessionID)

	acceptOpts := &websocket.AcceptOptions{
		OriginPatterns: g.allowedOriginPatterns(r),
	}
	wsConn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}
	wsConn.SetReadLimit(256 * 1024)
	defer wsConn.CloseNow()

	var wsWriteMu sync.Mutex
	sendWS := func(msg wsServerMessage) {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		payload, mErr := json.Marshal(msg)
		if mErr != nil {
			return
		}
		writeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = wsConn.Write(writeCtx, websocket.MessageText, payload)
	}

	var (
		authMethods  []ssh.AuthMethod
		sshUser      string
		credProvider string
		issuedCert   *broker.IssuedSSHCert
		wipeAuth     func()
	)

	actorCtx := broker.ActorContext{
		UserID:   user.ID,
		Email:    user.Email,
		Role:     string(user.Role),
		ClientIP: clientIP,
	}

	if target.UseSSHCA {
		sendWS(wsServerMessage{
			Type:    "status",
			Message: "Making a certificate for this session...",
		})
		expTime, parseErr := store.ParseTime(grant.ExpiresAt)
		if parseErr != nil {
			sendWS(wsServerMessage{Type: "error", Message: "Invalid grant expiry timestamp"})
			_ = wsConn.Close(websocket.StatusInternalError, "invalid grant expiry")
			return
		}
		issuedCert, err = g.broker.IssueEphemeralUserCert(
			ctx, actorCtx, target.SSHCertPrincipal, target.ID, target.Name, sessionID, grant.ID, expTime,
		)
		if err != nil {
			sendWS(wsServerMessage{Type: "error", Message: "Sliprail could not make an SSH certificate for this session: " + err.Error()})
			_ = wsConn.Close(websocket.StatusInternalError, "ssh ca error")
			return
		}
		sshUser = issuedCert.Principal
		authMethods = []ssh.AuthMethod{ssh.PublicKeys(issuedCert.Signer)}
		credProvider = "ssh_user_ca"
	} else {
		sendWS(wsServerMessage{
			Type:    "status",
			Message: fmt.Sprintf("Signing in to %s...", target.Name),
		})

		secretPayload, credMeta, resolveErr := g.broker.Resolve(ctx, actorCtx, target.CredentialID, destination(target), sessionID, grant.ID)
		if resolveErr != nil {
			sendWS(wsServerMessage{Type: "error", Message: explainCredentialError(resolveErr)})
			_ = wsConn.Close(websocket.StatusInternalError, "credential error")
			return
		}

		authMethods, sshUser, wipeAuth, err = buildSSHAuthMethods(secretPayload, credMeta)
		secretPayload.Wipe()
		if err != nil {
			sendWS(wsServerMessage{Type: "error", Message: "SSH authentication setup failed: " + err.Error()})
			_ = wsConn.Close(websocket.StatusInternalError, "auth setup error")
			return
		}
		credProvider = string(credMeta.Provider)
	}
	if wipeAuth != nil {
		defer wipeAuth()
	}

	// Host key verification: enforce pinned fingerprint when configured, otherwise record audited TOFU.
	var presentedFingerprint string
	hostKeyCallback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		presentedFingerprint = fp
		if strings.TrimSpace(target.HostKeyFingerprint) != "" && !hostKeyFingerprintMatches(target.HostKeyFingerprint, fp) {
			return fmt.Errorf("SSH host key mismatch: expected %s, got %s", target.HostKeyFingerprint, fp)
		}
		return nil
	}

	sshCfg := &ssh.ClientConfig{
		User:            sshUser,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         10 * time.Second,
	}

	addr := net.JoinHostPort(target.Hostname, strconv.Itoa(target.Port))
	sendWS(wsServerMessage{
		Type:    "status",
		Message: fmt.Sprintf("Connecting to %s...", target.Name),
	})

	sshClient, err := ssh.Dial("tcp", addr, sshCfg)
	if issuedCert != nil {
		issuedCert.Wipe()
	}
	if wipeAuth != nil {
		wipeAuth()
	}
	if err != nil {
		if g.audit != nil {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
				Action:     "session.failed",
				Outcome:    "failed",
				Severity:   "medium",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				SessionID:  sessionID,
				GrantID:    grant.ID,
				ClientIP:   clientIP,
				Details:    map[string]any{"error": err.Error(), "host_key": presentedFingerprint},
			})
		}
		sendWS(wsServerMessage{Type: "error", Message: explainSSHError(err, target)})
		_ = wsConn.Close(websocket.StatusInternalError, "ssh dial failed")
		return
	}
	defer sshClient.Close()

	sshSession, err := sshClient.NewSession()
	if err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "Failed to create SSH session: " + err.Error()})
		return
	}
	defer sshSession.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSession.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "PTY allocation failed: " + err.Error()})
		return
	}

	stdinPipe, err := sshSession.StdinPipe()
	if err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "SSH stdin unavailable: " + err.Error()})
		return
	}
	stdoutPipe, err := sshSession.StdoutPipe()
	if err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "SSH stdout unavailable: " + err.Error()})
		return
	}
	stderrPipe, err := sshSession.StderrPipe()
	if err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "SSH stderr unavailable: " + err.Error()})
		return
	}

	title := fmt.Sprintf("Sliprail PAM: %s -> %s (%s)", user.Email, target.Name, target.Environment)
	recorder, recordingKey, err := StartRecording(g.pam, g.cfg.RecordingsDir, sessionID, title, cols, rows, g.cfg.MaxRecordingBytes)
	if err != nil {
		sendWS(wsServerMessage{Type: "error", Message: "Session recorder failed to initialise: " + err.Error()})
		return
	}

	nowStr := store.FormatTime(store.NowUTC())
	if _, err := g.pam.CreateSession(context.Background(), pam.PAMSession{
		ID:                 sessionID,
		GrantID:            grant.ID,
		TargetID:           target.ID,
		TargetName:         target.Name,
		Protocol:           pam.ProtocolSSH,
		UserID:             user.ID,
		UserEmail:          user.Email,
		ClientIP:           clientIP,
		Status:             pam.SessionActive,
		HostKeyFingerprint: presentedFingerprint,
		RecordingPath:      recorder.path,
		RecordingKey:       recordingKey,
		StartedAt:          nowStr,
		ExpiresAt:          grant.ExpiresAt,
	}); err != nil {
		recPath, _, _, _ := recorder.Close()
		if recPath != "" {
			_ = os.Remove(recPath)
		}
		sendWS(wsServerMessage{Type: "error", Message: "Failed to persist session record: " + err.Error()})
		return
	}

	if err := sshSession.Shell(); err != nil {
		recPath, _, _, _ := recorder.Close()
		if recPath != "" {
			_ = os.Remove(recPath)
		}
		_ = g.pam.FinalizeSession(context.Background(), sessionID, pam.SessionFailed, "", "", 0, 0, "system", err.Error())
		if g.audit != nil {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
				Action:     "session.failed",
				Outcome:    "failed",
				Severity:   "medium",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				SessionID:  sessionID,
				GrantID:    grant.ID,
				ClientIP:   clientIP,
				Details:    map[string]any{"error": err.Error(), "stage": "remote_shell"},
			})
		}
		sendWS(wsServerMessage{Type: "error", Message: "Failed to start remote shell: " + err.Error()})
		return
	}

	bannerText := g.formattedSessionBanner(target.Name, grant.ID)
	idleTimeout := EffectiveIdleTimeout(g.cfg.SSHIdleTimeout, target.IdleTimeoutMinutes)
	startDetails := map[string]any{
		"protocol":                       "ssh",
		"credential_provider":            credProvider,
		"host_key_fingerprint":           presentedFingerprint,
		"expires_at":                     grant.ExpiresAt,
		"banner_presented":               bannerText != "",
		"effective_idle_timeout_seconds": int(idleTimeout.Seconds()),
	}
	if issuedCert != nil {
		startDetails["cert_serial"] = issuedCert.Serial
		startDetails["cert_key_id"] = issuedCert.KeyID
		startDetails["cert_valid_before"] = issuedCert.ValidBefore
		startDetails["ca_fingerprint"] = issuedCert.CAFingerprint
	}
	if g.audit != nil {
		_, _ = g.audit.Record(context.Background(), audit.Entry{
			Action:     "session.started",
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			SessionID:  sessionID,
			GrantID:    grant.ID,
			ClientIP:   clientIP,
			TicketRef:  grant.TicketRef,
			Details:    startDetails,
		})
	}

	sendWS(wsServerMessage{
		Type:               "session",
		SessionID:          sessionID,
		TargetName:         target.Name,
		ExpiresAt:          grant.ExpiresAt,
		HostKeyFingerprint: presentedFingerprint,
	})
	if bannerText != "" {
		_ = recorder.WriteMarker("Legal notice shown (ISM-0408)")
		_ = recorder.WriteOutput([]byte(bannerText))
		sendWS(wsServerMessage{Type: "output", Data: bannerText})
	}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	var (
		termMu       sync.Mutex
		stdinMu      sync.Mutex
		stdinClosed  bool
		finalStatus  = pam.SessionEnded
		termBy       string
		termReason   string
		ending       = NewEnding()
		lastActivity atomic.Int64
	)
	lastActivity.Store(time.Now().UnixNano())

	closeStdinOnce := func() {
		stdinMu.Lock()
		if !stdinClosed {
			stdinClosed = true
			_ = stdinPipe.Close()
		}
		stdinMu.Unlock()
	}

	writeStdin := func(raw []byte) error {
		stdinMu.Lock()
		defer stdinMu.Unlock()
		if stdinClosed {
			return io.ErrClosedPipe
		}
		_, err := stdinPipe.Write(raw)
		return err
	}

	broadcaster := NewSessionBroadcaster()
	broadcaster.Resize(cols, rows)

	terminate := func(status pam.SessionStatus, actorEmail, reason string) {
		banner, safeReason := "", strings.TrimSpace(sanitiseTerminalText(reason))
		ending.Run(func() {
			termMu.Lock()
			finalStatus = status
			termBy = actorEmail
			termReason = reason
			termMu.Unlock()
			_ = sshClient.Close()

			if status == pam.SessionKilled || status == pam.SessionExpired {
				banner = formatTerminationBanner(actorEmail, reason)
				_ = recorder.WriteOutput([]byte(banner))
				_ = recorder.WriteMarker(fmt.Sprintf("%s: %s", status, safeReason))
				broadcaster.PublishOutput([]byte(banner))
			}
			broadcaster.Close(string(status), reason)
		}, func() {
			if banner != "" {
				sendWS(wsServerMessage{Type: "output", Data: banner})
				sendWS(wsServerMessage{Type: "terminated", Status: string(status), Reason: safeReason})
			}
			_ = wsConn.Close(websocket.StatusNormalClosure, reason)
		}, func() {
			sessCancel()
			go func() { _ = wsConn.CloseNow() }() // waits for the close above, if that is still going
		})
	}

	g.registry.RegisterObservable(LiveSessionMeta{
		SessionID:  sessionID,
		GrantID:    grant.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		UserEmail:  user.Email,
		ExpiresAt:  grant.ExpiresAt,
	}, broadcaster, func(actorEmail, reason string, expired bool) {
		if expired {
			terminate(pam.SessionExpired, actorEmail, reason)
		} else {
			terminate(pam.SessionKilled, actorEmail, reason)
		}
	})
	defer func() {
		termMu.Lock()
		st := finalStatus
		rs := termReason
		termMu.Unlock()
		broadcaster.Close(string(st), rs)
		g.registry.Unregister(sessionID)
	}()

	// Enforce hard expiry deadline in-session in addition to background reaper, with live re-arming on grant extension.
	var (
		timerMu      sync.Mutex
		expiryTimer  *time.Timer
		timerStopped bool
	)
	armExpiryTimer := func(expTime time.Time) {
		timerMu.Lock()
		defer timerMu.Unlock()
		if expiryTimer != nil {
			expiryTimer.Stop()
			expiryTimer = nil
		}
		if timerStopped || sessCtx.Err() != nil {
			return
		}
		wait := time.Until(expTime)
		if wait <= 0 {
			go terminate(pam.SessionExpired, "system:timer", pam.ReasonTimeEnded)
			return
		}
		expiryTimer = time.AfterFunc(wait, func() {
			terminate(pam.SessionExpired, "system:timer", pam.ReasonTimeEnded)
		})
	}
	defer func() {
		timerMu.Lock()
		timerStopped = true
		if expiryTimer != nil {
			expiryTimer.Stop()
			expiryTimer = nil
		}
		timerMu.Unlock()
	}()
	if expTime, parseErr := store.ParseTime(grant.ExpiresAt); parseErr == nil {
		armExpiryTimer(expTime)
	}
	g.registry.SetExtendCallback(sessionID, func(newExp time.Time, actorEmail, reason string) {
		armExpiryTimer(newExp)
		newExpStr := store.FormatTime(newExp)
		safeActor := strings.TrimSpace(sanitiseTerminalText(actorEmail))
		safeReason := strings.TrimSpace(sanitiseTerminalText(reason))
		banner := formatExtensionBanner(newExpStr, safeActor, safeReason)
		_ = recorder.WriteMarker(fmt.Sprintf("Extended until %s by %s: %s", newExpStr, safeActor, safeReason))
		broadcaster.PublishOutput([]byte(banner))
		go sendWS(wsServerMessage{
			Type:      "grant_extended",
			SessionID: sessionID,
			ExpiresAt: newExpStr,
			Message:   fmt.Sprintf("Access extended by %s (%s)", safeActor, safeReason),
		})
	})
	if current, _, err := g.pam.ValidateActiveGrant(context.Background(), grant.ID, user.ID); err != nil {
		// Access ended while the session was being set up, before the kill switch could find it.
		terminate(pam.SessionKilled, "system:grant", "Access ended while connecting: "+err.Error())
	} else if expTime, err := store.ParseTime(current.ExpiresAt); err == nil {
		armExpiryTimer(expTime)
	}

	// Enforce ISM-0428 idle session timeout (strictest of global config and per-target override).
	if idleTimeout > 0 {
		checkEvery := idleTimeout / 4
		if checkEvery < 50*time.Millisecond {
			checkEvery = 50 * time.Millisecond
		}
		if checkEvery > 5*time.Second {
			checkEvery = 5 * time.Second
		}
		go func() {
			ticker := time.NewTicker(checkEvery)
			defer ticker.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-ticker.C:
					last := time.Unix(0, lastActivity.Load())
					if time.Since(last) >= idleTimeout {
						if g.audit != nil {
							_, _ = g.audit.Record(context.Background(), audit.Entry{
								Action:     "session.idle_timeout",
								Outcome:    "success",
								Severity:   "low",
								ActorEmail: "system:idle-timeout",
								ActorRole:  "system",
								TargetID:   target.ID,
								TargetName: target.Name,
								SessionID:  sessionID,
								GrantID:    grant.ID,
								Reason:     fmt.Sprintf("Idle timeout of %s exceeded (ISM-0428)", idleTimeout),
							})
						}
						terminate(pam.SessionExpired, "system:idle-timeout", "Idle timeout: no activity for "+pam.PlainDuration(idleTimeout))
						return
					}
				}
			}
		}()
	}

	// Periodic SSH keepalive to detect dropped peers cleanly.
	if g.cfg.SSHKeepaliveInterval > 0 {
		go func() {
			ticker := time.NewTicker(g.cfg.SSHKeepaliveInterval)
			defer ticker.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-ticker.C:
					_, _, kaErr := sshClient.SendRequest("keepalive@openssh.com", true, nil)
					if kaErr != nil {
						return
					}
				}
			}
		}()
	}

	guard := NewCommandGuard(g.pam, g.audit, recorder, audit.Entry{
		ActorID: user.ID, ActorEmail: user.Email, ActorRole: string(user.Role), TargetID: target.ID, TargetName: target.Name,
		SessionID: sessionID, GrantID: grant.ID, ClientIP: clientIP,
	}, target.EAMTier)
	guard.Resize(cols, rows)

	var (
		streamWG sync.WaitGroup
		capOnce  sync.Once
	)
	pipeOutput := func(src io.Reader) {
		defer streamWG.Done()
		buf := make([]byte, 4096)
		for {
			n, readErr := src.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				recErr := recorder.WriteOutput(chunk)
				if recErr != nil && !errors.Is(recErr, ErrRecordingSizeCapExceeded) {
					log.Printf("session %s: %v", sessionID, recErr)
					terminate(pam.SessionKilled, "system:recorder", "The session could not be recorded, so it was ended")
					return
				}
				if recErr != nil {
					capOnce.Do(func() {
						reason := fmt.Sprintf("The recording reached its limit of %d bytes", g.cfg.MaxRecordingBytes)
						if g.audit != nil {
							_, _ = g.audit.Record(context.Background(), audit.Entry{
								Action:     "session.recording_cap_reached",
								Outcome:    "success",
								Severity:   "high",
								ActorEmail: "system:recorder",
								ActorRole:  "system",
								TargetID:   target.ID,
								TargetName: target.Name,
								SessionID:  sessionID,
								GrantID:    grant.ID,
								ClientIP:   clientIP,
								Reason:     reason,
								Details: map[string]any{
									"max_recording_bytes": g.cfg.MaxRecordingBytes,
									"recording_bytes":     recorder.BytesWritten(),
								},
							})
						}
						terminate(pam.SessionKilled, "system:recorder", reason)
					})
					return
				}
				guard.ObserveOutput(chunk)
				broadcaster.PublishOutput(chunk)
				sendWS(wsServerMessage{Type: "output", Data: string(chunk)})
			}
			if readErr != nil {
				return
			}
		}
	}

	streamWG.Add(2)
	go pipeOutput(stdoutPipe)
	go pipeOutput(stderrPipe)

	// Browser -> SSH reader goroutine.
	go func() {
		defer sessCancel()
		for {
			_, data, readErr := wsConn.Read(sessCtx)
			if readErr != nil {
				closeStdinOnce()
				_ = sshSession.Close()
				return
			}
			var msg wsClientMessage
			if uErr := json.Unmarshal(data, &msg); uErr != nil {
				continue
			}
			switch msg.Type {
			case "input":
				if msg.Data == "" {
					continue
				}
				lastActivity.Store(time.Now().UnixNano())
				raw := []byte(msg.Data)
				blocked, err := guard.Input(raw, writeStdin)
				if errors.Is(err, ErrNotSent) {
					return // the host has gone
				}
				if err != nil {
					log.Printf("session %s: %v", sessionID, err)
					terminate(pam.SessionKilled, "system:policy", "Commands could not be checked and logged, so the session was ended")
					return
				}
				if blocked != nil {
					// Send Ctrl-C in place of Enter, so the command never runs on the remote host.
					_ = writeStdin([]byte{0x03})
					terminate(pam.SessionKilled, "system:policy", blocked.String())
					return
				}
			case "resize":
				if msg.Cols >= 20 && msg.Cols <= 400 && msg.Rows >= 8 && msg.Rows <= 200 {
					_ = sshSession.WindowChange(msg.Rows, msg.Cols)
					guard.Resize(msg.Cols, msg.Rows)
					_ = recorder.WriteResize(msg.Cols, msg.Rows)
					broadcaster.Resize(msg.Cols, msg.Rows)
				}
			case "ping":
				sendWS(wsServerMessage{Type: "pong"})
			}
		}
	}()

	// Wait for remote shell exit or termination.
	_ = sshSession.Wait()
	ending.WaitFor(&streamWG)

	guard.Finish()
	recPath, recSHA, recBytes, _ := recorder.Close()

	termMu.Lock()
	status := finalStatus
	by := termBy
	reason := termReason
	termMu.Unlock()

	_ = g.pam.FinalizeSession(
		context.Background(),
		sessionID,
		status,
		recPath,
		recSHA,
		recBytes,
		guard.Count(),
		by,
		reason,
	)

	endAction := "session.ended"
	if status == pam.SessionExpired {
		endAction = "session.expired"
	}
	if g.audit != nil {
		_, _ = g.audit.Record(context.Background(), audit.Entry{
			Action:     endAction,
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			SessionID:  sessionID,
			GrantID:    grant.ID,
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"status":           string(status),
				"command_count":    guard.Count(),
				"recording_sha256": recSHA,
				"recording_bytes":  recBytes,
				"terminated_by":    by,
			},
		})
		if recPath != "" && recSHA != "" {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
				Action:     "session.recording_sealed",
				Outcome:    "success",
				ActorEmail: "system:recorder",
				ActorRole:  "system",
				TargetID:   target.ID,
				TargetName: target.Name,
				SessionID:  sessionID,
				GrantID:    grant.ID,
				Details: map[string]any{
					"recording_sha256": recSHA,
					"recording_bytes":  recBytes,
				},
			})
		}
	}
}

var watchRoles = []auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}

const (
	watchCheckEvery  = 5 * time.Second        // how often to check that the observer may still watch
	watchCheckOutput = 200 * time.Millisecond // and at least this recently before showing them more
)

func (g *Gateway) handleWatchSession(w http.ResponseWriter, r *http.Request, accounts *auth.Service) {
	ctx := r.Context()
	spectator := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)
	sessionID := r.PathValue("id")

	if err := g.validateWebSocketOriginScheme(r); err != nil {
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}

	broadcaster, meta, ok := g.registry.GetObservable(sessionID)
	if !ok {
		g.refuse(w, r, http.StatusNotFound, "This session has ended. Its recording is under Sessions.")
		return
	}

	backlog, subCh, unsub, closed, limitReached := broadcaster.TrySubscribe()
	if limitReached {
		g.refuse(w, r, http.StatusTooManyRequests, "Too many people are watching this session already.")
		return
	}
	defer unsub()

	acceptOpts := &websocket.AcceptOptions{
		OriginPatterns: g.allowedOriginPatterns(r),
	}
	wsConn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}
	wsConn.SetReadLimit(16 * 1024)
	defer wsConn.CloseNow()

	if g.audit != nil {
		_, _ = g.audit.Record(context.Background(), audit.Entry{
			Action:     "session.watch_started",
			Outcome:    "success",
			ActorID:    spectator.ID,
			ActorEmail: spectator.Email,
			ActorRole:  string(spectator.Role),
			TargetID:   meta.TargetID,
			TargetName: meta.TargetName,
			SessionID:  meta.SessionID,
			GrantID:    meta.GrantID,
			ClientIP:   clientIP,
			Details: map[string]any{
				"observed_operator": meta.UserEmail,
				"mode":              "read_only_spectator",
			},
		})
	}
	defer func() {
		if g.audit != nil {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
				Action:     "session.watch_ended",
				Outcome:    "success",
				ActorID:    spectator.ID,
				ActorEmail: spectator.Email,
				ActorRole:  string(spectator.Role),
				TargetID:   meta.TargetID,
				TargetName: meta.TargetName,
				SessionID:  meta.SessionID,
				GrantID:    meta.GrantID,
				ClientIP:   clientIP,
			})
		}
	}()

	var writeMu sync.Mutex
	sendFrame := func(msg wsServerMessage) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		b, mErr := json.Marshal(msg)
		if mErr != nil {
			return mErr
		}
		wCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return wsConn.Write(wCtx, websocket.MessageText, b)
	}

	cols, rows := broadcaster.Size()
	_ = sendFrame(wsServerMessage{
		Type:       "spectator_meta",
		Cols:       cols,
		Rows:       rows,
		SessionID:  meta.SessionID,
		TargetName: meta.TargetName,
		Operator:   meta.UserEmail,
		ExpiresAt:  meta.ExpiresAt,
	})
	if len(backlog) > 0 {
		_ = sendFrame(wsServerMessage{Type: "output", Data: string(backlog)})
	}
	if closed {
		_ = sendFrame(wsServerMessage{Type: "terminated", Status: "ended", Reason: "Session already ended"})
		_ = wsConn.Close(websocket.StatusNormalClosure, "session ended")
		return
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()

	// Strict read-only enforcement: discard any client input messages and exit on disconnect.
	go func() {
		defer watchCancel()
		for {
			_, data, rErr := wsConn.Read(watchCtx)
			if rErr != nil {
				return
			}
			var msg wsClientMessage
			if json.Unmarshal(data, &msg) == nil && msg.Type == "ping" {
				_ = sendFrame(wsServerMessage{Type: "pong"})
			}
		}
	}()

	checked, mayWatch := time.Now(), true
	check := func(atMost time.Duration) bool {
		if mayWatch && time.Since(checked) >= atMost {
			u, err := accounts.GetUserByID(watchCtx, spectator.ID)
			mayWatch, checked = err == nil && u.Enabled && u.HasAnyRole(watchRoles...) && accounts.IsSignedIn(watchCtx, auth.ExtractSessionToken(r)), time.Now()
			if !mayWatch {
				_ = sendFrame(wsServerMessage{Type: "terminated", Status: "ended", Reason: "You can no longer watch this session"})
				_ = wsConn.Close(websocket.StatusPolicyViolation, "not allowed")
			}
		}
		return mayWatch
	}
	recheck := time.NewTicker(watchCheckEvery)
	defer recheck.Stop()
	for {
		select {
		case <-watchCtx.Done():
			return
		case <-recheck.C:
			if !check(0) {
				return
			}
		case ev, ok := <-subCh:
			if ok && !check(watchCheckOutput) {
				return
			}
			if !ok {
				_ = wsConn.Close(websocket.StatusNormalClosure, "session closed")
				return
			}
			if ev.Type == "resize" {
				if err := sendFrame(wsServerMessage{Type: "resize", Cols: ev.Cols, Rows: ev.Rows}); err != nil {
					return
				}
			} else if ev.Type == "output" {
				if err := sendFrame(wsServerMessage{Type: "output", Data: ev.Data}); err != nil {
					return
				}
			} else if ev.Type == "terminated" {
				_ = sendFrame(wsServerMessage{Type: "terminated", Status: ev.Status, Reason: ev.Reason})
				_ = wsConn.Close(websocket.StatusNormalClosure, ev.Reason)
				return
			}
		}
	}
}

func (g *Gateway) handleGetRecording(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	sessionID := r.PathValue("id")

	ses, err := g.pam.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, pam.ErrSessionNotFound) {
			api.WriteError(w, http.StatusNotFound, err.Error())
			return
		}
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if user.Role == auth.RoleOperator && ses.UserID != user.ID {
		api.WriteError(w, http.StatusForbidden, "cannot view another operator's recording")
		return
	}
	if ses.RecordingPath == "" {
		api.WriteError(w, http.StatusNotFound, "session has no recording")
		return
	}
	if !pathWithinDir(g.cfg.RecordingsDir, ses.RecordingPath) {
		if g.audit != nil {
			_, _ = g.audit.Record(ctx, audit.Entry{
				Action:     "session.recording_path_rejected",
				Outcome:    "refused",
				Severity:   "high",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   ses.TargetID,
				TargetName: ses.TargetName,
				SessionID:  ses.ID,
				GrantID:    ses.GrantID,
				ClientIP:   auth.ClientIP(r),
				Reason:     "Recording path escaped SLIPRAIL_RECORDINGS_DIR containment boundary",
			})
		}
		api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
		return
	}

	isGuac := strings.HasSuffix(strings.ToLower(ses.RecordingPath), ".guac")
	recording, err := g.pam.OpenRecording(ses)
	hasher := sha256.New()
	var size int64
	changed := false // and what comes before the change is shown
	if err == nil {
		defer recording.Close()
		var from io.Reader = recording
		if !isGuac { // Sliprail makes these itself, and never larger than this
			from = io.LimitReader(recording, maxRecordingReadBytes+1)
		}
		size, err = io.Copy(hasher, from)
		if changed = changedAfter(size, err); changed {
			err = nil
		}
		if err == nil && !isGuac && size > maxRecordingReadBytes {
			err = errRecordingTooLarge
		}
		if err == nil {
			err = recording.Rewind()
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			api.WriteError(w, http.StatusNotFound, "recording file not found on disk")
		case errors.Is(err, errRecordingNotRegular):
			api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
		case errors.Is(err, errRecordingTooLarge):
			api.WriteError(w, http.StatusRequestEntityTooLarge, err.Error())
		default:
			api.WriteError(w, http.StatusInternalServerError, "failed to read recording: "+err.Error())
		}
		return
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	verified := !changed && digestMatchesConstantTime(actualSHA, ses.RecordingSHA256)

	if g.audit != nil {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "session.playback_viewed",
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"integrity_verified": verified,
				"recording_sha256":   actualSHA,
			},
		})
	}

	if isGuac {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/x-asciicast; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Sliprail-Recording-Verified", strconv.FormatBool(verified))
	w.Header().Set("X-Sliprail-Recording-SHA256", actualSHA)
	if r.URL.Query().Get("download") == "1" {
		ext := ".cast"
		if isGuac {
			ext = ".guac"
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sliprail-session-%s%s"`, sanitiseSessionFilenameID(ses.ID), ext))
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(recording, size)) // a remote desktop recording can be too large to hold in memory
}

func (g *Gateway) handleGetTranscript(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	sessionID := r.PathValue("id")

	ses, err := g.pam.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, pam.ErrSessionNotFound) {
			api.WriteError(w, http.StatusNotFound, err.Error())
			return
		}
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if user.Role == auth.RoleOperator && ses.UserID != user.ID {
		api.WriteError(w, http.StatusForbidden, "cannot export another operator's transcript")
		return
	}
	if ses.RecordingPath == "" {
		api.WriteError(w, http.StatusNotFound, "session has no recording")
		return
	}
	if !pathWithinDir(g.cfg.RecordingsDir, ses.RecordingPath) {
		if g.audit != nil {
			_, _ = g.audit.Record(ctx, audit.Entry{
				Action:     "session.recording_path_rejected",
				Outcome:    "refused",
				Severity:   "high",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   ses.TargetID,
				TargetName: ses.TargetName,
				SessionID:  ses.ID,
				GrantID:    ses.GrantID,
				ClientIP:   auth.ClientIP(r),
				Reason:     "Recording path escaped SLIPRAIL_RECORDINGS_DIR containment boundary during transcript export",
			})
		}
		api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
		return
	}
	if strings.HasSuffix(strings.ToLower(ses.RecordingPath), ".guac") {
		api.WriteError(w, http.StatusBadRequest, "plain-text transcripts apply only to asciicast SSH sessions")
		return
	}

	raw, verified, err := g.readRecordingOf(ses)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			api.WriteError(w, http.StatusNotFound, "recording file not found on disk")
			return
		}
		if errors.Is(err, errRecordingNotRegular) {
			api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
			return
		}
		if errors.Is(err, errRecordingTooLarge) {
			api.WriteError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		api.WriteError(w, http.StatusInternalServerError, "failed to open recording: "+err.Error())
		return
	}
	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])

	transcript, err := RenderAsciicastTranscript(bytes.NewReader(raw), TranscriptMeta{
		SessionID:         ses.ID,
		TargetName:        ses.TargetName,
		Operator:          ses.UserEmail,
		StartedAt:         ses.StartedAt,
		EndedAt:           ses.EndedAt,
		RecordingSHA256:   actualSHA,
		RecordingVerified: verified,
	})
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "failed to render transcript: "+err.Error())
		return
	}

	if g.audit != nil {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "session.transcript_exported",
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"integrity_verified": verified,
				"recording_sha256":   actualSHA,
			},
		})
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Sliprail-Recording-Verified", strconv.FormatBool(verified))
	w.Header().Set("X-Sliprail-Recording-SHA256", actualSHA)
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sliprail-transcript-%s.txt"`, sanitiseSessionFilenameID(ses.ID)))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, transcript)
}

func sanitiseSessionFilenameID(id string) string {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return -1
	}, id)
	if clean == "" {
		return "session"
	}
	return clean
}

// hostKeyFingerprintMatches compares a pinned OpenSSH host key fingerprint against a
// presented SHA-256 fingerprint in constant time. Only the leading "SHA256:" algorithm
// prefix is case-insensitive; the base64 digest payload is strictly case-sensitive so no
// bits of cryptographic collision resistance are lost.
func hostKeyFingerprintMatches(pinned, presented string) bool {
	normalise := func(s string) string {
		s = strings.TrimSpace(s)
		if len(s) >= 7 && strings.EqualFold(s[:7], "SHA256:") {
			return "SHA256:" + s[7:]
		}
		return s
	}
	p := normalise(pinned)
	g := normalise(presented)
	if p == "" || g == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(p), []byte(g)) == 1
}

func buildSSHAuthMethods(payload *broker.SecretPayload, meta broker.CredentialMetadata) ([]ssh.AuthMethod, string, func(), error) {
	sshUser := strings.TrimSpace(payload.Username)
	if sshUser == "" {
		sshUser = strings.TrimSpace(meta.Username)
	}
	if sshUser == "" {
		return nil, "", nil, errors.New("credential is missing SSH username")
	}

	var (
		methods []ssh.AuthMethod
		rawKey  any
	)
	if len(payload.PrivateKey) > 0 {
		var err error
		if len(payload.Passphrase) > 0 {
			rawKey, err = ssh.ParseRawPrivateKeyWithPassphrase(payload.PrivateKey, payload.Passphrase)
		} else {
			rawKey, err = ssh.ParseRawPrivateKey(payload.PrivateKey)
		}
		if err != nil {
			return nil, "", nil, fmt.Errorf("parse brokered SSH private key: %w", err)
		}
		signer, err := ssh.NewSignerFromKey(rawKey)
		if err != nil {
			vault.WipeParsedPrivateKey(rawKey)
			return nil, "", nil, fmt.Errorf("build SSH signer from private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if len(payload.Password) > 0 {
		pw := string(payload.Password)
		methods = append(methods, ssh.Password(pw))
		methods = append(methods, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = pw
			}
			return answers, nil
		}))
	}
	if len(methods) == 0 {
		vault.WipeParsedPrivateKey(rawKey)
		return nil, "", nil, errors.New("brokered credential contains neither SSH private key nor password")
	}
	var wipeOnce sync.Once
	wipe := func() {
		wipeOnce.Do(func() {
			vault.WipeParsedPrivateKey(rawKey)
			rawKey = nil
		})
	}
	return methods, sshUser, wipe, nil
}

func (g *Gateway) allowedOriginPatterns(r *http.Request) []string {
	patterns := []string{r.Host}
	if parsed, err := url.Parse(g.cfg.BaseURL); err == nil && parsed.Host != "" && parsed.Host != r.Host {
		patterns = append(patterns, parsed.Host)
	}
	if g.cfg.DemoMode {
		patterns = append(patterns, "localhost:*", "127.0.0.1:*")
	}
	return patterns
}

func parseBoundedInt(raw string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}
