package rdp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// GuacdAdapter activates browser-streamed HTML5 RDP sessions via a self-hosted Apache Guacamole daemon (guacd).
type GuacdAdapter struct {
	GatewayHost string
	GuacdAddr   string
}

func (a *GuacdAdapter) Name() string { return "guacd-websocket-bridge" }
func (a *GuacdAdapter) Mode() string { return "guacd-html5-websocket-and-rdp-ticket" }
func (a *GuacdAdapter) SupportsBrowserStreaming() bool {
	return strings.TrimSpace(a.GuacdAddr) != ""
}

func (a *GuacdAdapter) BuildDescriptor(t LaunchTicket) string {
	native := &NativeBrokerAdapter{GatewayHost: a.GatewayHost}
	return native.BuildDescriptor(t)
}

// EncodeGuacInstruction formats elements using the Guacamole wire protocol:
// <rune-len>.<elem>,<rune-len>.<elem>;
func EncodeGuacInstruction(elements ...string) string {
	var b strings.Builder
	for i, el := range elements {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(el)))
		b.WriteByte('.')
		b.WriteString(el)
	}
	b.WriteByte(';')
	return b.String()
}

const (
	maxGuacElements         = 256
	maxGuacLenDigits        = 10
	maxGuacRuneLength       = 1 << 20
	maxGuacInstructionRunes = 2 << 20
	maxGuacGrowHint         = 4096
)

// ReadGuacInstruction reads a single complete Guacamole instruction terminated by ';',
// enforcing strict bounds on length-prefix digits, element size, total instruction runes, and element count.
func ReadGuacInstruction(r *bufio.Reader) ([]string, error) {
	var elements []string
	totalRunes := 0
	for {
		if len(elements) >= maxGuacElements {
			return nil, fmt.Errorf("Guacamole instruction exceeded maximum %d elements", maxGuacElements)
		}
		var digits [maxGuacLenDigits]byte
		nDigits := 0
		for {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			if b == '.' {
				break
			}
			if b < '0' || b > '9' || nDigits >= maxGuacLenDigits {
				return nil, fmt.Errorf("invalid Guacamole element length prefix")
			}
			digits[nDigits] = b
			nDigits++
		}
		if nDigits == 0 {
			return nil, fmt.Errorf("empty Guacamole element length")
		}
		runeCount, err := strconv.Atoi(string(digits[:nDigits]))
		if err != nil || runeCount < 0 || runeCount > maxGuacRuneLength {
			return nil, fmt.Errorf("invalid Guacamole element length %q", string(digits[:nDigits]))
		}
		if totalRunes+runeCount > maxGuacInstructionRunes {
			return nil, fmt.Errorf("Guacamole instruction exceeded maximum %d runes", maxGuacInstructionRunes)
		}
		totalRunes += runeCount

		var elem strings.Builder
		growHint := runeCount
		if growHint > maxGuacGrowHint {
			growHint = maxGuacGrowHint
		}
		elem.Grow(growHint)
		for i := 0; i < runeCount; i++ {
			rn, _, rErr := r.ReadRune()
			if rErr != nil {
				return nil, rErr
			}
			elem.WriteRune(rn)
		}
		elements = append(elements, elem.String())

		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if sep == ';' {
			return elements, nil
		}
		if sep != ',' {
			return nil, fmt.Errorf("unexpected Guacamole delimiter %q", sep)
		}
	}
}

// refuseConnection explains to a browser or another client why a desktop cannot be opened.
func (s *Service) refuseConnection(w http.ResponseWriter, r *http.Request, status int, message string) {
	api.RefuseConnection(w, r, status, message, &websocket.AcceptOptions{OriginPatterns: s.allowedOriginPatterns(r), Subprotocols: []string{"guacamole"}},
		EncodeGuacInstruction("error", message, "519")+EncodeGuacInstruction("disconnect"))
}

// handleRDPWebSocket bridges a browser WebSocket client to a self-hosted guacd daemon
// with server-side credential injection, Tier 0 clipboard restriction, expiry enforcement, and live kill switch.
func (s *Service) handleRDPWebSocket(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)

	if err := s.validateWebSocketOriginScheme(r); err != nil {
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}

	guacdAddr := strings.TrimSpace(s.cfg.GuacdAddr)
	if guacdAddr == "" {
		s.refuseConnection(w, r, http.StatusServiceUnavailable, "Remote desktop is not set up on this server. Ask an administrator to set SLIPRAIL_GUACD_ADDR.")
		return
	}

	if recDir := strings.TrimSpace(s.cfg.RecordingsDir); recDir != "" {
		if info, lErr := os.Lstat(recDir); lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				s.refuseConnection(w, r, http.StatusServiceUnavailable, "session recordings directory rejected by storage containment policy")
				return
			}
		}
	}

	grantID := strings.TrimSpace(r.URL.Query().Get("grant_id"))
	if grantID == "" {
		s.refuseConnection(w, r, http.StatusBadRequest, "grant_id query parameter is required")
		return
	}

	grant, target, err := s.pam.ValidateActiveGrant(ctx, grantID, user.ID)
	if err != nil {
		if errors.Is(err, pam.ErrSystemFrozen) {
			s.refuseConnection(w, r, http.StatusLocked, err.Error())
			return
		}
		s.refuseConnection(w, r, http.StatusForbidden, err.Error())
		return
	}
	if err := s.pam.ValidateSourceIP(ctx, target, user, grant.ID, clientIP); err != nil {
		s.refuseConnection(w, r, http.StatusForbidden, err.Error())
		return
	}
	if target.Protocol != pam.ProtocolRDP {
		s.refuseConnection(w, r, http.StatusBadRequest, "target protocol is not rdp")
		return
	}
	if target.CredentialID == "" {
		s.refuseConnection(w, r, http.StatusBadRequest, target.Name+" cannot be used yet, because it has no credential. Ask an administrator to edit it under Targets.")
		return
	}

	if s.cfg.AuditSinkRequired && s.audit != nil && s.audit.IsSinkDegraded() {
		_, _ = s.audit.Record(ctx, audit.Entry{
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
		s.refuseConnection(w, r, http.StatusServiceUnavailable, "Nobody can start a session now, because the audit log does not reach the SIEM. Ask an administrator.")
		return
	}

	width := parseBoundedRDPInt(r.URL.Query().Get("width"), 1280, 640, 3840)
	height := parseBoundedRDPInt(r.URL.Query().Get("height"), 800, 480, 2160)
	dpi := parseBoundedRDPInt(r.URL.Query().Get("dpi"), 96, 72, 240)

	sessionID := uuid.NewString()
	if s.registry != nil {
		if conflict, ok := s.registry.TryAcquireSessionSlot(sshproxy.LiveSessionMeta{
			SessionID:  sessionID,
			GrantID:    grant.ID,
			TargetID:   target.ID,
			TargetName: target.Name,
			UserEmail:  user.Email,
			ExpiresAt:  grant.ExpiresAt,
		}, target.ExclusiveSession, s.cfg.MaxConcurrentSessions, s.cfg.MaxUserSessions); !ok {
			if conflict.Kind == sshproxy.SlotConflictExclusiveTarget {
				if s.audit != nil {
					_, _ = s.audit.Record(ctx, audit.Entry{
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
				s.refuseConnection(w, r, http.StatusConflict, fmt.Sprintf("%s allows one session at a time, and %s is using it now.", target.Name, conflict.Holder.UserEmail))
				return
			}
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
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
			s.refuseConnection(w, r, http.StatusTooManyRequests, fmt.Sprintf("The limit of %d open sessions is reached. Try again when one has ended.", conflict.Limit))
			return
		}
		defer s.registry.ReleaseSessionSlot(target.ID, sessionID)
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns: s.allowedOriginPatterns(r),
		Subprotocols:   []string{"guacamole"},
	})
	if err != nil {
		return
	}
	defer wsConn.CloseNow()
	wsConn.SetReadLimit(2 << 20)

	// A browser cannot see why a WebSocket was refused, so from here on failures are sent over the connection.
	// The operator gets the reason, and the audit log also gets the detail.
	refuse := func(severity, reason, detail string) {
		if s.audit != nil {
			_, _ = s.audit.Record(context.Background(), audit.Entry{
				Action:     "session.failed",
				Outcome:    "failed",
				Severity:   severity,
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				SessionID:  sessionID,
				GrantID:    grant.ID,
				ClientIP:   clientIP,
				Reason:     reason,
				Details:    map[string]any{"protocol": "rdp", "error": detail},
			})
		}
		wCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = wsConn.Write(wCtx, websocket.MessageText, []byte(EncodeGuacInstruction("error", reason, "519")+EncodeGuacInstruction("disconnect")))
		_ = wsConn.Close(websocket.StatusInternalError, "not started")
	}

	payload, meta, err := s.broker.Resolve(ctx, broker.ActorContext{
		UserID:   user.ID,
		Email:    user.Email,
		Role:     string(user.Role),
		ClientIP: clientIP,
	}, target.CredentialID, broker.Destination{TargetID: target.ID, TargetName: target.Name, Host: target.Hostname, Port: target.Port}, sessionID, grant.ID)
	if err != nil {
		reason := "Sliprail could not read the password for this target. Ask an administrator to test the credential."
		if errors.Is(err, broker.ErrHostNotAllowed) {
			reason = "The credential for this target may not be used for this host. Ask an administrator to check it."
		}
		refuse("medium", reason, err.Error())
		return
	}

	username := payload.Username
	if username == "" {
		username = meta.Username
	}
	domain := payload.Domain

	guacConn, err := net.DialTimeout("tcp", guacdAddr, 10*time.Second)
	if err != nil {
		payload.Wipe()
		refuse("medium", "Sliprail could not reach guacd, the service that opens remote desktops. Ask an administrator to check that it is running.", err.Error())
		return
	}
	defer guacConn.Close()

	guacReader := bufio.NewReader(guacConn)
	connID, err := performGuacdRDPHandshake(guacConn, guacReader, guacHandshakeParams{
		Hostname:      target.Hostname,
		Port:          target.Port,
		Username:      username,
		Password:      payload.Password,
		Domain:        domain,
		Width:         width,
		Height:        height,
		DPI:           dpi,
		Tier0Lockdown: target.EAMTier == 0,
		RecordingDir:  s.cfg.RecordingsDir,
		RecordingName: sessionID + ".guac",
	})
	payload.Wipe()
	if err != nil {
		refuse("medium", "guacd, the service that opens remote desktops, refused the connection. Ask an administrator to check its log.", err.Error())
		return
	}

	// guacd writes the recording, so check that it did before anyone sees or touches the desktop.
	recording := filepath.Join(s.cfg.RecordingsDir, sessionID+".guac")
	if !recordingStarted(ctx, recording) {
		_ = guacConn.Close()
		refuse("high", "This session could not be recorded, so it was not started. Ask an administrator to check that guacd and Sliprail share the recordings folder.",
			"guacd did not create a recording that Sliprail can read")
		return
	}

	nowStr := store.FormatTime(store.NowUTC())
	if _, err := s.pam.CreateSession(context.Background(), pam.PAMSession{
		ID:         sessionID,
		GrantID:    grant.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   pam.ProtocolRDP,
		UserID:     user.ID,
		UserEmail:  user.Email,
		ClientIP:   clientIP,
		Status:     pam.SessionActive,
		StartedAt:  nowStr,
		ExpiresAt:  grant.ExpiresAt,

		RecordingPath: recording, // so that it can be sealed after a crash
	}); err != nil {
		_, _ = io.WriteString(guacConn, EncodeGuacInstruction("disconnect"))
		_ = wsConn.Close(websocket.StatusInternalError, "persist session failed")
		return
	}

	idleTimeout := sshproxy.EffectiveIdleTimeout(s.cfg.SSHIdleTimeout, target.IdleTimeoutMinutes)
	if s.audit != nil {
		_, _ = s.audit.Record(context.Background(), audit.Entry{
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
			Details: map[string]any{
				"protocol":                       "rdp",
				"adapter":                        "guacd-websocket-bridge",
				"guacd_connection_id":            connID,
				"tier0_lockdown":                 target.EAMTier == 0,
				"effective_idle_timeout_seconds": int(idleTimeout.Seconds()),
			},
		})
	}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	var (
		termMu      sync.Mutex
		wsWriteMu   sync.Mutex
		guacWriteMu sync.Mutex
		ending      = sshproxy.NewEnding()
		finalStatus = pam.SessionEnded
		termBy      string
		termReason  string
		guacdError  []string // as guacd sent it
	)

	sendWS := func(instruction string) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		wCtx, cancel := context.WithTimeout(sessCtx, 5*time.Second)
		defer cancel()
		return wsConn.Write(wCtx, websocket.MessageText, []byte(instruction))
	}

	// Notify browser client with Guacamole ready instruction + Sliprail session ID metadata.
	_ = sendWS(EncodeGuacInstruction("ready", connID))
	_ = sendWS(EncodeGuacInstruction("sliprail_session", sessionID, grant.ExpiresAt))

	terminate := func(status pam.SessionStatus, actorEmail, reason string) {
		ending.Run(func() {
			termMu.Lock()
			finalStatus = status
			termBy = actorEmail
			termReason = reason
			termMu.Unlock()

			// The deadline also releases a write that guacd is not reading, and with it the lock.
			_ = guacConn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
			guacWriteMu.Lock()
			_, _ = io.WriteString(guacConn, EncodeGuacInstruction("disconnect"))
			guacWriteMu.Unlock()
			_ = guacConn.Close()
		}, func() {
			wsWriteMu.Lock()
			defer wsWriteMu.Unlock()
			for _, instr := range []string{
				EncodeGuacInstruction("error", reason, "519"),
				EncodeGuacInstruction("disconnect"),
			} {
				wCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = wsConn.Write(wCtx, websocket.MessageText, []byte(instr))
				cancel()
			}
		}, func() {
			sessCancel()
			go func() { _ = wsConn.CloseNow() }()
		})
	}

	if s.registry != nil {
		s.registry.RegisterObservable(sshproxy.LiveSessionMeta{
			SessionID:  sessionID,
			GrantID:    grant.ID,
			TargetID:   target.ID,
			TargetName: target.Name,
			UserEmail:  user.Email,
			ExpiresAt:  grant.ExpiresAt,
		}, nil, func(actorEmail, reason string, expired bool) {
			if expired {
				terminate(pam.SessionExpired, actorEmail, reason)
			} else {
				terminate(pam.SessionKilled, actorEmail, reason)
			}
		})
		defer s.registry.Unregister(sessionID)
	}

	var (
		timerMu      sync.Mutex
		expiryTimer  *time.Timer
		timerStopped bool
		lastActivity atomic.Int64
	)
	lastActivity.Store(time.Now().UnixNano())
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
	if s.registry != nil {
		s.registry.SetExtendCallback(sessionID, func(newExp time.Time, _ string, _ string) {
			armExpiryTimer(newExp)
			go func() { _ = sendWS(EncodeGuacInstruction("sliprail_extended", store.FormatTime(newExp))) }()
		})
	}
	if current, _, err := s.pam.ValidateActiveGrant(context.Background(), grant.ID, user.ID); err != nil {
		// Access ended while the session was being set up, before the kill switch could find it.
		terminate(pam.SessionKilled, "system:grant", "Access ended while connecting: "+err.Error())
	} else if expTime, err := store.ParseTime(current.ExpiresAt); err == nil {
		armExpiryTimer(expTime)
	}

	// Enforce ISM-0428 idle session timeout (strictest of global config and per-target override).
	// Only interactive browser frames (not automated Guacamole sync/nop heartbeats) reset activity.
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
						if s.audit != nil {
							_, _ = s.audit.Record(context.Background(), audit.Entry{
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
								Details:    map[string]any{"protocol": "rdp"},
							})
						}
						terminate(pam.SessionExpired, "system:idle-timeout", "Idle timeout: no activity for "+pam.PlainDuration(idleTimeout))
						return
					}
				}
			}
		}()
	}

	var (
		wg              sync.WaitGroup
		clipBlockedOnce sync.Once
		personLeft      atomic.Bool // the browser has said goodbye, so whatever guacd does next is no fault
	)
	recordClipboardBlocked := func(direction, opcode string) {
		clipBlockedOnce.Do(func() {
			if s.audit != nil {
				_, _ = s.audit.Record(context.Background(), audit.Entry{
					Action:     "session.rdp_clipboard_blocked",
					Outcome:    "refused",
					Severity:   "medium",
					ActorID:    user.ID,
					ActorEmail: user.Email,
					ActorRole:  string(user.Role),
					TargetID:   target.ID,
					TargetName: target.Name,
					SessionID:  sessionID,
					GrantID:    grant.ID,
					ClientIP:   clientIP,
					Reason:     "Tier 0 RDP clipboard or file redirection blocked at gateway",
					Details: map[string]any{
						"direction": direction,
						"opcode":    opcode,
					},
				})
			}
		})
	}

	wg.Add(2)

	// guacd -> browser
	go func() {
		defer wg.Done()
		defer sessCancel()
		for {
			instr, rErr := ReadGuacInstruction(guacReader)
			if rErr != nil {
				if sessCtx.Err() == nil && !personLeft.Load() { // guacd says "disconnect" first if all is well. This does nothing if the session is already ending.
					termMu.Lock()
					guacdError = []string{rErr.Error()}
					termMu.Unlock()
					terminate(pam.SessionFailed, "system:guacd", lostGuacd)
				}
				ending.Wait()
				_ = wsConn.CloseNow()
				return
			}
			if len(instr) > 0 && instr[0] == "disconnect" && !personLeft.Load() { // it would wait for the browser before it closes the connection
				terminate(pam.SessionEnded, "system:guacd", "The desktop was closed on the server")
				return
			}
			if len(instr) > 0 && instr[0] == "error" { // guacd would keep the connection open
				reason, failed := explainGuacdError(instr)
				termMu.Lock()
				guacdError = instr[1:]
				termMu.Unlock()
				if failed {
					terminate(pam.SessionFailed, "system:guacd", reason)
				} else {
					terminate(pam.SessionEnded, "system:guacd", reason)
				}
				return
			}
			if target.EAMTier == 0 && len(instr) > 0 && isTier0BlockedGuacOpcode(instr[0]) {
				recordClipboardBlocked("outbound", instr[0])
				continue
			}
			if wErr := sendWS(EncodeGuacInstruction(instr...)); wErr != nil {
				_ = guacConn.Close()
				return
			}
		}
	}()

	// browser -> guacd
	go func() {
		defer wg.Done()
		defer sessCancel()
		for {
			_, data, rErr := wsConn.Read(sessCtx)
			if rErr != nil {
				sessCancel()
				_ = guacConn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
				guacWriteMu.Lock()
				_, _ = io.WriteString(guacConn, EncodeGuacInstruction("disconnect")) // or guacd goes on for 15 seconds
				guacWriteMu.Unlock()
				_ = guacConn.Close()
				_ = wsConn.CloseNow()
				return
			}
			outBytes := data
			if target.EAMTier == 0 {
				filtered, blockedOp := filterTier0BrowserGuacFrames(data)
				if blockedOp != "" {
					recordClipboardBlocked("inbound", blockedOp)
				}
				if len(filtered) == 0 {
					continue
				}
				outBytes = filtered
			}
			if hasGuacUserActivity(outBytes) {
				lastActivity.Store(time.Now().UnixNano())
			}
			if saysGoodbye(outBytes) {
				personLeft.Store(true)
			}
			guacWriteMu.Lock()
			_, wErr := guacConn.Write(outBytes)
			guacWriteMu.Unlock()
			if wErr != nil {
				ending.Wait()
				sessCancel()
				_ = wsConn.CloseNow()
				return
			}
		}
	}()

	ending.WaitFor(&wg)
	if s.registry != nil {
		s.registry.HostGone(sessionID) // waiting for guacd must not keep anyone from connecting again
	}

	termMu.Lock()
	status := finalStatus
	by := termBy
	reason := termReason
	fromGuacd := guacdError
	termMu.Unlock()

	recPath := ""
	recSHA := ""
	var recBytes int64
	if err := recfile.WhenFinished(recording, func() (err error) {
		recSHA, recBytes, err = hashGuacRecording(recording)
		return err
	}); err == nil {
		recPath = recording
	} else if s.audit != nil {
		_, _ = s.audit.Record(context.Background(), audit.Entry{
			Action:     "session.recording_missing",
			Outcome:    "failed",
			Severity:   "high",
			ActorEmail: "system:recorder",
			ActorRole:  "system",
			TargetID:   target.ID,
			TargetName: target.Name,
			SessionID:  sessionID,
			GrantID:    grant.ID,
			Reason:     "The recording was there when the session began, but could not be read when it ended.",
			Details:    map[string]any{"protocol": "rdp"},
		})
	}

	_ = s.pam.FinalizeSession(context.Background(), sessionID, status, recPath, recSHA, recBytes, 0, by, reason)
	endAction, outcome, severity := "session.ended", "success", ""
	switch status {
	case pam.SessionExpired:
		endAction = "session.expired"
	case pam.SessionFailed:
		endAction, outcome, severity = "session.failed", "failed", "medium"
	}
	details := map[string]any{
		"protocol":         "rdp",
		"status":           string(status),
		"terminated_by":    by,
		"recording_sha256": recSHA,
		"recording_bytes":  recBytes,
	}
	if len(fromGuacd) > 0 {
		details["error"] = strings.Join(fromGuacd, " ")
	}
	if s.audit != nil {
		_, _ = s.audit.Record(context.Background(), audit.Entry{
			Action:     endAction,
			Outcome:    outcome,
			Severity:   severity,
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			SessionID:  sessionID,
			GrantID:    grant.ID,
			ClientIP:   clientIP,
			Reason:     reason,
			Details:    details,
		})
		if recPath != "" && recSHA != "" {
			_, _ = s.audit.Record(context.Background(), audit.Entry{
				Action:     "session.recording_sealed",
				Outcome:    "success",
				ActorEmail: "system:recorder",
				ActorRole:  "system",
				TargetID:   target.ID,
				TargetName: target.Name,
				SessionID:  sessionID,
				GrantID:    grant.ID,
				Details: map[string]any{
					"protocol":         "rdp",
					"recording_sha256": recSHA,
					"recording_bytes":  recBytes,
				},
			})
		}
	}
	if recPath != "" { // guacd wrote it, so it could not be encrypted before. This can take long, and a server that stops does not wait
		if err := s.pam.EncryptFinishedRecording(context.Background(), sessionID); err != nil {
			log.Printf("session %s: the recording is not encrypted: %v", sessionID, err)
		}
	}
}

func isTier0BlockedGuacOpcode(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "clipboard", "file", "pipe":
		return true
	default:
		return false
	}
}

// saysGoodbye reports whether the browser ends the connection with this message.
func saysGoodbye(data []byte) bool {
	r := bufio.NewReader(bytes.NewReader(data))
	for {
		instr, err := ReadGuacInstruction(r)
		if err != nil || len(instr) == 0 {
			return false
		}
		if instr[0] == "disconnect" {
			return true
		}
	}
}

// hasGuacUserActivity returns true when data contains at least one interactive Guacamole
// instruction from the operator (ignoring passive protocol keepalives like sync, nop, ack, end).
func hasGuacUserActivity(data []byte) bool {
	r := bufio.NewReader(bytes.NewReader(data))
	for {
		for {
			b, err := r.ReadByte()
			if err != nil {
				return false
			}
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				_ = r.UnreadByte()
				break
			}
		}
		instr, err := ReadGuacInstruction(r)
		if err != nil || len(instr) == 0 {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(instr[0])) {
		case "nop", "sync", "ack", "end", "":
			continue
		default:
			return true
		}
	}
}

// filterTier0BrowserGuacFrames parses all Guacamole instructions in a browser WebSocket message,
// drops any Tier 0 prohibited clipboard/file/pipe instructions (preventing whitespace or zero-padded
// length framing evasions), and fails closed on malformed frames.
func filterTier0BrowserGuacFrames(data []byte) ([]byte, string) {
	r := bufio.NewReader(bytes.NewReader(data))
	var out bytes.Buffer
	blockedOp := ""

	for {
		// Consume optional inter-instruction whitespace before checking EOF.
		for {
			b, err := r.ReadByte()
			if err != nil {
				return out.Bytes(), blockedOp
			}
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				_ = r.UnreadByte()
				break
			}
		}
		instr, err := ReadGuacInstruction(r)
		if err != nil {
			// Fail closed on malformed frames under Tier 0 lockdown so obfuscated instructions cannot slip through.
			return nil, blockedOp
		}
		if len(instr) > 0 && isTier0BlockedGuacOpcode(instr[0]) {
			if blockedOp == "" {
				blockedOp = strings.ToLower(strings.TrimSpace(instr[0]))
			}
			continue
		}
		out.WriteString(EncodeGuacInstruction(instr...))
	}
}

// recordingStartLimit is how long guacd has to create the recording. It does so before it contacts the desktop.
const recordingStartLimit = 5 * time.Second

// recordingStarted waits for the recording to appear, and checks that Sliprail can read it.
func recordingStarted(ctx context.Context, path string) bool {
	ctx, cancel := context.WithTimeout(ctx, recordingStartLimit)
	defer cancel()
	for {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			if f, err := os.Open(path); err == nil {
				_ = f.Close()
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func hashGuacRecording(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", 0, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(info, ffi) {
		return "", 0, os.ErrNotExist
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type guacHandshakeParams struct {
	Hostname      string
	Port          int
	Username      string
	Password      []byte
	Domain        string
	Width         int
	Height        int
	DPI           int
	Tier0Lockdown bool
	RecordingDir  string
	RecordingName string
}

func performGuacdRDPHandshake(conn net.Conn, reader *bufio.Reader, p guacHandshakeParams) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := io.WriteString(conn, EncodeGuacInstruction("select", "rdp")); err != nil {
		return "", fmt.Errorf("send select: %w", err)
	}

	argsInstr, err := ReadGuacInstruction(reader)
	if err != nil {
		return "", fmt.Errorf("read args: %w", err)
	}
	if len(argsInstr) < 1 || argsInstr[0] != "args" {
		return "", fmt.Errorf("expected guacd args instruction, got %v", argsInstr)
	}

	// Send client display capabilities.
	for _, instr := range []string{
		EncodeGuacInstruction("size", strconv.Itoa(p.Width), strconv.Itoa(p.Height), strconv.Itoa(p.DPI)),
		EncodeGuacInstruction("audio"),
		EncodeGuacInstruction("video"),
		EncodeGuacInstruction("image", "image/png", "image/jpeg"),
	} {
		if _, err := io.WriteString(conn, instr); err != nil {
			return "", fmt.Errorf("send capability: %w", err)
		}
	}

	paramValues := map[string][]byte{
		"hostname":              []byte(p.Hostname),
		"port":                  []byte(strconv.Itoa(p.Port)),
		"username":              []byte(p.Username),
		"password":              p.Password,
		"domain":                []byte(p.Domain),
		"security":              []byte("nla"),
		"ignore-cert":           []byte("false"),
		"resize-method":         []byte("display-update"),
		"enable-drive":          []byte("false"),
		"disable-download":      []byte("true"),
		"disable-upload":        []byte("true"),
		"recording-path":        []byte(p.RecordingDir),
		"recording-name":        []byte(p.RecordingName),
		"create-recording-path": []byte("true"),
	}
	if p.Tier0Lockdown {
		paramValues["disable-copy"] = []byte("true")
		paramValues["disable-paste"] = []byte("true")
	}

	var connectBuf bytes.Buffer
	writeGuacElemBytes := func(idx int, elem []byte) {
		if idx > 0 {
			connectBuf.WriteByte(',')
		}
		connectBuf.WriteString(strconv.Itoa(utf8.RuneCount(elem)))
		connectBuf.WriteByte('.')
		connectBuf.Write(elem)
	}
	writeGuacElemBytes(0, []byte("connect"))
	for i, argName := range argsInstr[1:] {
		if strings.HasPrefix(argName, "VERSION_") {
			writeGuacElemBytes(i+1, []byte(argName))
			continue
		}
		writeGuacElemBytes(i+1, paramValues[argName])
	}
	connectBuf.WriteByte(';')
	connectBytes := connectBuf.Bytes()
	defer vault.ZeroBytes(connectBytes)

	if _, err := conn.Write(connectBytes); err != nil {
		return "", fmt.Errorf("send connect: %w", err)
	}

	readyInstr, err := ReadGuacInstruction(reader)
	if err != nil {
		return "", fmt.Errorf("read ready: %w", err)
	}
	if len(readyInstr) < 2 || readyInstr[0] != "ready" {
		return "", fmt.Errorf("guacd rejected connect: %v", readyInstr)
	}
	return readyInstr[1], nil
}

func (s *Service) validateWebSocketOriginScheme(r *http.Request) error {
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
		(!s.cfg.DemoMode && strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.cfg.BaseURL)), "https://"))
	if requireHTTPS && scheme != "https" {
		return errors.New("WebSocket Origin must use https when serving over TLS")
	}
	return nil
}

func (s *Service) allowedOriginPatterns(r *http.Request) []string {
	patterns := []string{r.Host}
	if parsed, err := url.Parse(s.cfg.BaseURL); err == nil && parsed.Host != "" && parsed.Host != r.Host {
		patterns = append(patterns, parsed.Host)
	}
	if s.cfg.DemoMode {
		patterns = append(patterns, "localhost:*", "127.0.0.1:*")
	}
	return patterns
}

func parseBoundedRDPInt(raw string, fallback, minVal, maxVal int) int {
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

func decodeRedeemBody(r *http.Request) (string, error) {
	var body struct {
		LaunchToken string `json:"launch_token"`
	}
	if err := api.DecodeJSON(r, &body); err != nil {
		return "", err
	}
	if strings.TrimSpace(body.LaunchToken) == "" {
		return "", errors.New("launch_token is required")
	}
	return strings.TrimSpace(body.LaunchToken), nil
}
