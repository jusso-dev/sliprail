package sshproxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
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

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	bastionTicketPrefix       = "bstr_"
	bastionTicketTTL          = 2 * time.Minute
	maxPendingBastionTickets  = 1024
	defaultBastionMaxConns    = 128
	defaultBastionChanTimeout = 15 * time.Second

	// maxLoggedRefusals is enough to see what a connection tried, without letting it flood the audit log.
	maxLoggedRefusals = 20
)

// BastionTicket is returned to an authenticated operator so they can open a native OpenSSH
// terminal (`ssh -p <port> bstr_...@<host>`) through Sliprail's audited bastion proxy.
// No target credential ever appears in this payload.
type BastionTicket struct {
	Token           string `json:"token"`
	GrantID         string `json:"grant_id"`
	TargetName      string `json:"target_name"`
	BastionHost     string `json:"bastion_host"`
	BastionPort     int    `json:"bastion_port"`
	ExpiresAt       string `json:"expires_at"`
	SSHCommand      string `json:"ssh_command"`
	FileTransfer    string `json:"file_transfer,omitempty"` // download, upload, or both; empty if files cannot be copied
	SFTPCommand     string `json:"sftp_command,omitempty"`
	HostFingerprint string `json:"host_fingerprint,omitempty"`
	HostPublicKey   string `json:"host_public_key,omitempty"` // as in known_hosts, so that a client can pin it
}

type pendingBastionTicket struct {
	tokenHash  string
	grantID    string
	user       *auth.User
	targetID   string
	targetName string
	expiresAt  time.Time
}

func hashBastionToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (g *Gateway) handleIssueBastionTicket(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)
	grantID := r.PathValue("id")

	g.bastionMu.Lock()
	listenAddr := g.bastionAddr
	bastionFP, bastionKey := g.bastionFingerprint, g.bastionPublicKey
	g.bastionMu.Unlock()
	if listenAddr == "" {
		api.WriteError(w, http.StatusServiceUnavailable, "this server does not accept SSH clients. Open the terminal in the console instead, or ask an administrator to set SLIPRAIL_SSH_LISTEN_ADDR")
		return
	}

	grant, target, err := g.pam.ValidateActiveGrant(ctx, grantID, user.ID)
	if err != nil {
		if errors.Is(err, pam.ErrSystemFrozen) {
			api.WriteError(w, http.StatusLocked, err.Error())
			return
		}
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := g.pam.ValidateSourceIP(ctx, target, user, grant.ID, clientIP); err != nil {
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}
	if target.Protocol != pam.ProtocolSSH {
		api.WriteError(w, http.StatusBadRequest, "only SSH targets can be used with an SSH client")
		return
	}
	if !target.UseSSHCA && target.CredentialID == "" {
		api.WriteError(w, http.StatusBadRequest, "this target has no stored credential and does not use SSH certificates")
		return
	}
	if g.cfg.AuditSinkRequired && g.audit != nil && g.audit.IsSinkDegraded() {
		api.WriteError(w, http.StatusServiceUnavailable, audit.SessionsPaused)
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
		api.WriteError(w, http.StatusForbidden, noHostKey(target))
		return
	}

	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		api.WriteError(w, http.StatusInternalServerError, "generate bastion ticket entropy failed")
		return
	}
	rawToken := bastionTicketPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	vault.ZeroBytes(rawBytes)
	tokHash := hashBastionToken(rawToken)

	now := time.Now().UTC()
	exp := now.Add(bastionTicketTTL)
	if grantExp, parseErr := store.ParseTime(grant.ExpiresAt); parseErr == nil && grantExp.Before(exp) {
		exp = grantExp
	}

	userCopy := *user
	g.bastionMu.Lock()
	// Sweep expired unredeemed tickets opportunistically.
	for h, pt := range g.bastionTickets {
		if now.After(pt.expiresAt) {
			delete(g.bastionTickets, h)
		}
	}
	if len(g.bastionTickets) >= maxPendingBastionTickets {
		g.bastionMu.Unlock()
		api.WriteError(w, http.StatusTooManyRequests, "too many SSH commands are waiting to be used, so try again in two minutes")
		return
	}
	g.bastionTickets[tokHash] = &pendingBastionTicket{
		tokenHash:  tokHash,
		grantID:    grant.ID,
		user:       &userCopy,
		targetID:   target.ID,
		targetName: target.Name,
		expiresAt:  exp,
	}
	g.bastionMu.Unlock()

	host, port := g.resolveBastionPublicEndpoint(listenAddr)
	sshCmd := fmt.Sprintf("ssh -o StrictHostKeyChecking=accept-new -p %d %s@%s", port, rawToken, host)
	var fileTransfer, sftpCmd string
	if mode := target.FileTransfer(); mode.Allowed() {
		fileTransfer = string(mode)
		sftpCmd = fmt.Sprintf("sftp -o StrictHostKeyChecking=accept-new -P %d %s@%s", port, rawToken, bracketIPv6(host))
	}

	if g.audit != nil {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "session.bastion_ticket_issued",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    grant.ID,
			ClientIP:   clientIP,
			Details: map[string]any{
				"expires_at": store.FormatTime(exp),
			},
		})
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"ticket": BastionTicket{
			Token:           rawToken,
			GrantID:         grant.ID,
			TargetName:      target.Name,
			BastionHost:     host,
			BastionPort:     port,
			ExpiresAt:       store.FormatTime(exp),
			SSHCommand:      sshCmd,
			FileTransfer:    fileTransfer,
			SFTPCommand:     sftpCmd,
			HostFingerprint: bastionFP,
			HostPublicKey:   bastionKey,
		},
	})
}

// bracketIPv6 writes an address the way sftp and scp need it, because they use a colon to separate the path.
func bracketIPv6(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// SFTPAddress returns the address for sftp and scp, for example "bstr_...@pam.example.com.au".
func (t BastionTicket) SFTPAddress() string { return t.Token + "@" + bracketIPv6(t.BastionHost) }

func (g *Gateway) resolveBastionPublicEndpoint(listenAddr string) (string, int) {
	port := 22222
	if _, pStr, err := net.SplitHostPort(listenAddr); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			port = p
		}
	}
	if pub := strings.TrimSpace(g.cfg.SSHPublicHost); pub != "" {
		if h, pStr, err := net.SplitHostPort(pub); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
				return h, p
			}
		}
		if strings.HasPrefix(pub, "[") && strings.HasSuffix(pub, "]") && len(pub) > 2 {
			return pub[1 : len(pub)-1], port
		}
		return pub, port
	}
	host := "localhost"
	if u, err := url.Parse(g.cfg.BaseURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return host, port
}

func (g *Gateway) consumeBastionTicket(rawToken string) (*pendingBastionTicket, bool) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, bastionTicketPrefix) {
		return nil, false
	}
	tokHash := hashBastionToken(rawToken)
	g.bastionMu.Lock()
	defer g.bastionMu.Unlock()
	pt, ok := g.bastionTickets[tokHash]
	if !ok {
		return nil, false
	}
	// Consume immediately so ticket replay is impossible.
	delete(g.bastionTickets, tokHash)
	if time.Now().UTC().After(pt.expiresAt) {
		return nil, false
	}
	return pt, true
}

// StartBastionServer starts Sliprail's built-in native OpenSSH bastion listener on listenAddr.
// Operators connect with their native `ssh` client using a short-lived single-use bastion ticket,
// receiving identical recording, RE2 command policy enforcement, shadow mode, and kill-switch control.
func (g *Gateway) StartBastionServer(ctx context.Context, listenAddr string) (net.Listener, string, error) {
	hostSigner, err := loadOrCreateBastionHostKey(g.cfg.DBPath)
	if err != nil {
		return nil, "", fmt.Errorf("init bastion host key: %w", err)
	}
	fingerprint := ssh.FingerprintSHA256(hostSigner.PublicKey())

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, "", fmt.Errorf("listen native SSH bastion on %s: %w", listenAddr, err)
	}

	g.bastionMu.Lock()
	g.bastionAddr = ln.Addr().String()
	g.bastionFingerprint = fingerprint
	g.bastionPublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	maxConns := g.bastionMaxConns
	g.bastionMu.Unlock()
	if maxConns <= 0 {
		maxConns = defaultBastionMaxConns
	}
	sem := make(chan struct{}, maxConns)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				if ctx.Err() != nil || errors.Is(aErr, net.ErrClosed) {
					return
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			select {
			case sem <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-sem }()
					g.handleBastionConn(ctx, c, hostSigner)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()

	return ln, fingerprint, nil
}

func (g *Gateway) handleBastionConn(ctx context.Context, rawConn net.Conn, hostSigner ssh.Signer) {
	defer rawConn.Close()

	clientIP := rawConn.RemoteAddr().String()
	if h, _, err := net.SplitHostPort(clientIP); err == nil {
		clientIP = h
	}

	g.bastionMu.Lock()
	limiter := g.bastionLimiter
	g.bastionMu.Unlock()
	if limiter != nil {
		if allowed, retryAfter := limiter.Allow(clientIP); !allowed {
			if g.audit == nil {
				return
			}
			g.audit.RecordOften(context.Background(), auth.NetworkKey(clientIP), "addresses", clientIP, audit.Entry{
				Action:   "session.bastion_rate_limited",
				Outcome:  "refused",
				Severity: "medium",
				ClientIP: clientIP,
				Reason:   "Native SSH bastion connection throttled after repeated invalid ticket attempts",
				Details:  map[string]any{"retry_after_seconds": int(retryAfter.Seconds())},
			})
			return
		}
	}

	var authedTicket *pendingBastionTicket
	var authedOnce sync.Mutex

	validateUserToken := func(candidate string) (*ssh.Permissions, error) {
		authedOnce.Lock()
		defer authedOnce.Unlock()
		if authedTicket != nil {
			return &ssh.Permissions{Extensions: map[string]string{"grant_id": authedTicket.grantID}}, nil
		}
		pt, ok := g.consumeBastionTicket(candidate)
		if !ok {
			if limiter != nil {
				limiter.RecordFailure(clientIP)
			}
			if g.audit != nil {
				_, _ = g.audit.Record(context.Background(), audit.Entry{
					Action:   "session.bastion_auth_failed",
					Outcome:  "denied",
					Severity: "medium",
					ClientIP: clientIP,
					Reason:   "Invalid, expired, or replayed native SSH bastion ticket",
				})
			}
			return nil, errors.New("invalid or expired Sliprail bastion ticket")
		}
		if limiter != nil {
			limiter.Reset(clientIP)
		}
		authedTicket = pt
		return &ssh.Permissions{Extensions: map[string]string{"grant_id": pt.grantID}}, nil
	}

	// Clients begin with this method, and then ask the person for a password. Nothing else can help if the name is a ticket that does not work,
	// so the connection ends there, and counts as one failure instead of five.
	var client ssh.ServerPreAuthConn
	explain := func(message string) {
		if client != nil {
			_ = client.SendAuthBanner("[SLIPRAIL] " + message + "\n")
		}
	}
	noted := false // the audit log has an attempt without a ticket from this connection
	byName := func(c ssh.ConnMetadata) (*ssh.Permissions, error) {
		perms, err := validateUserToken(c.User())
		switch {
		case err == nil:
			return perms, nil
		case strings.HasPrefix(c.User(), bastionTicketPrefix):
			explain(ticketRefused)
			return nil, &ssh.PartialSuccessError{} // no method is left
		}
		noted = true
		explain(ticketNeeded)
		return nil, err
	}
	srvCfg := &ssh.ServerConfig{
		PreAuthConnCallback:  func(c ssh.ServerPreAuthConn) { client = c },
		NoClientAuth:         true,
		NoClientAuthCallback: byName,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if strings.HasPrefix(c.User(), bastionTicketPrefix) {
				return byName(c)
			}
			return validateUserToken(string(pass))
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if noted && !strings.HasPrefix(c.User(), bastionTicketPrefix) {
				return nil, errors.New("the name is not a ticket") // it has been counted already, when the client began
			}
			return byName(c)
		},
	}
	if banner := strings.TrimSpace(sanitiseTerminalText(g.cfg.SessionBanner)); banner != "" {
		srvCfg.BannerCallback = func(_ ssh.ConnMetadata) string {
			return banner + "\n"
		}
	}
	srvCfg.AddHostKey(hostSigner)

	// Bound the SSH handshake to defend against slowloris TCP connections.
	_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, srvCfg)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	if authedTicket == nil {
		return
	}

	// Enforce a bounded wait for the client to open an interactive "session" channel
	// so `ssh -N` clients cannot park indefinitely on the bastion without a recorded session.
	g.bastionMu.Lock()
	chanTimeout := g.bastionChannelTimeout
	g.bastionMu.Unlock()
	if chanTimeout <= 0 {
		chanTimeout = defaultBastionChanTimeout
	}
	_ = rawConn.SetDeadline(time.Now().Add(chanTimeout))

	refused := 0
	refuse := func(newChan ssh.NewChannel, reason string) {
		if refused++; refused <= maxLoggedRefusals {
			if g.audit != nil {
				_, _ = g.audit.Record(context.Background(), audit.Entry{
					Action:     "session.bastion_channel_refused",
					Outcome:    "refused",
					Severity:   "high",
					ActorID:    authedTicket.user.ID,
					ActorEmail: authedTicket.user.Email,
					ActorRole:  string(authedTicket.user.Role),
					TargetID:   authedTicket.targetID,
					TargetName: authedTicket.targetName,
					GrantID:    authedTicket.grantID,
					ClientIP:   clientIP,
					Reason:     reason,
					Details:    map[string]any{"channel_type": newChan.ChannelType(), "further_refusals_not_logged": refused == maxLoggedRefusals},
				})
			}
		}
		_ = newChan.Reject(ssh.Prohibited, reason)
	}
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			refuse(newChan, fmt.Sprintf("Blocked non-interactive SSH channel type %q (port forwarding and tunnels are prohibited)", newChan.ChannelType()))
			continue
		}
		clientCh, chanReqs, err := newChan.Accept()
		if err != nil {
			return
		}
		_ = rawConn.SetDeadline(time.Time{})
		// Keep answering. The SSH library stops reading a connection whose channel requests are left waiting,
		// and then never notices that it has closed.
		go func() {
			for extra := range chans {
				refuse(extra, "Each ticket opens one session. Request another ticket for a second one")
			}
		}()
		g.proxyBastionSessionChannel(ctx, sshConn, clientCh, chanReqs, authedTicket, clientIP)
		go ssh.DiscardRequests(chanReqs)
		waitForHangUp(sshConn)
		return
	}
}

// waitForHangUp gives a client a moment to disconnect by itself. If Sliprail hangs up first, ssh and scp
// report that the connection was closed by the remote host, which reads like a failure.
func waitForHangUp(conn *ssh.ServerConn) {
	gone := make(chan struct{})
	go func() {
		_ = conn.Wait()
		close(gone)
	}()
	select {
	case <-gone:
	case <-time.After(clientNoticeTimeout):
	}
}

func (g *Gateway) proxyBastionSessionChannel(
	parentCtx context.Context,
	clientSSHConn *ssh.ServerConn,
	clientCh ssh.Channel,
	chanReqs <-chan *ssh.Request,
	ticket *pendingBastionTicket,
	clientIP string,
) {
	defer clientCh.Close()
	user := ticket.user

	writeClientErr := func(msg string) {
		_, _ = fmt.Fprintf(clientCh.Stderr(), "[SLIPRAIL] %s\r\n", strings.TrimSpace(sanitiseTerminalText(msg)))
	}

	grant, target, err := g.pam.ValidateActiveGrant(parentCtx, ticket.grantID, user.ID)
	if err != nil {
		writeClientErr("You cannot connect: " + err.Error())
		return
	}
	if err := g.pam.ValidateSourceIP(parentCtx, target, user, grant.ID, clientIP); err != nil {
		writeClientErr(err.Error())
		return
	}
	if g.cfg.AuditSinkRequired && g.audit != nil && g.audit.IsSinkDegraded() {
		writeClientErr(audit.SessionsPaused)
		return
	}
	if g.cfg.SSHStrictHostKey && strings.TrimSpace(target.HostKeyFingerprint) == "" {
		if g.audit != nil {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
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
		writeClientErr(noHostKey(target))
		return
	}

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
				_, _ = g.audit.Record(context.Background(), audit.Entry{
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
			writeClientErr(noSlot(target, conflict))
			return
		}
		if g.audit != nil {
			_, _ = g.audit.Record(context.Background(), audit.Entry{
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
		writeClientErr(noSlot(target, conflict))
		return
	}
	defer g.registry.ReleaseSessionSlot(target.ID, sessionID)

	// Wait for optional pty-req and initial shell request from the native SSH client.
	cols, rows := 120, 34
	termType := "xterm-256color"
	shellReady := make(chan struct{})
	var shellAccepted atomic.Bool
	fileTransfer := false // set before shellReady closes
	var resizeCh = make(chan [2]int, 8)
	clientGone := make(chan struct{}) // it closed the channel or the connection

	go func() {
		defer close(clientGone)
		shellStarted, refusedRequests := false, 0
		for req := range chanReqs {
			switch req.Type {
			case "pty-req":
				if shellStarted {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				tType, c, r := parsePTYReq(req.Payload)
				if tType != "" {
					termType = tType
				}
				if c > 0 && r > 0 {
					cols, rows = c, r
				}
				_ = req.Reply(true, nil)
			case "window-change":
				c, r := parseWindowChange(req.Payload)
				if c > 0 && r > 0 {
					select {
					case resizeCh <- [2]int{c, r}:
					default:
					}
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case "shell":
				_ = req.Reply(true, nil)
				if !shellStarted {
					shellStarted = true
					shellAccepted.Store(true)
					close(shellReady)
				}
			case "exec", "subsystem":
				wantsSFTP := req.Type == "subsystem" && subsystemName(req.Payload) == sftpSubsystem
				if wantsSFTP && !shellStarted && target.FileTransfer().Allowed() {
					_ = req.Reply(true, nil)
					shellStarted, fileTransfer = true, true
					shellAccepted.Store(true)
					close(shellReady)
					continue
				}
				refusal := fmt.Sprintf("Blocked non-interactive SSH request %q (Sliprail requires recorded interactive PTY shells)", req.Type)
				advice := ""
				switch {
				case wantsSFTP:
					refusal = "File transfer is not turned on for this target"
					advice = refusal
				case target.FileTransfer().Allowed():
					advice = "Only terminals and SFTP are available here. If you are using scp, leave out -O"
				}
				if refusedRequests++; refusedRequests == 1 && advice != "" {
					go writeClientErr(advice) // the client may not be reading, and its requests must still be answered
				}
				if g.audit != nil && refusedRequests <= maxLoggedRefusals {
					_, _ = g.audit.Record(context.Background(), audit.Entry{
						Action:     "session.bastion_channel_refused",
						Outcome:    "refused",
						Severity:   "high",
						ActorID:    user.ID,
						ActorEmail: user.Email,
						ActorRole:  string(user.Role),
						TargetID:   target.ID,
						TargetName: target.Name,
						GrantID:    grant.ID,
						ClientIP:   clientIP,
						Reason:     refusal,
						Details:    map[string]any{"request_type": req.Type, "further_refusals_not_logged": refusedRequests == maxLoggedRefusals},
					})
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
		if !shellStarted {
			close(shellReady)
		}
	}()

	select {
	case <-shellReady:
	case <-time.After(10 * time.Second):
		writeClientErr("Timed out waiting for interactive shell request")
		return
	case <-parentCtx.Done():
		return
	}
	if !shellAccepted.Load() {
		return
	}
	clientMode, title := "native_ssh_bastion", "Native SSH"
	notify := io.Writer(clientCh)
	if fileTransfer {
		clientMode, title = "native_sftp", "File Transfer"
		notify = clientCh.Stderr() // the main stream carries only SFTP packets
	}

	actorCtx := broker.ActorContext{
		UserID:   user.ID,
		Email:    user.Email,
		Role:     string(user.Role),
		ClientIP: clientIP,
	}
	session := audit.Entry{ActorID: user.ID, ActorEmail: user.Email, ActorRole: string(user.Role), TargetID: target.ID, TargetName: target.Name,
		SessionID: sessionID, GrantID: grant.ID, ClientIP: clientIP}
	failed := func(stage startStage, err error, details ...any) string {
		more := map[string]any{"client_mode": clientMode}
		for i := 0; i+1 < len(details); i += 2 {
			more[details[i].(string)] = details[i+1]
		}
		return g.notStarted(session, stage, err, more)
	}

	var (
		authMethods  []ssh.AuthMethod
		sshUser      string
		credProvider string
		issuedCert   *broker.IssuedSSHCert
		wipeAuth     func()
	)
	if target.UseSSHCA {
		expTime, parseErr := store.ParseTime(grant.ExpiresAt)
		if parseErr != nil {
			writeClientErr(failed(stageCertificate, parseErr))
			return
		}
		issuedCert, err = g.broker.IssueEphemeralUserCert(
			parentCtx, actorCtx, target.SSHCertPrincipal, target.ID, target.Name, sessionID, grant.ID, expTime,
		)
		if err != nil {
			writeClientErr(failed(stageCertificate, err))
			return
		}
		sshUser = issuedCert.Principal
		authMethods = []ssh.AuthMethod{ssh.PublicKeys(issuedCert.Signer)}
		credProvider = "ssh_user_ca"
	} else {
		secretPayload, credMeta, resolveErr := g.broker.Resolve(parentCtx, actorCtx, target.CredentialID, destination(target), sessionID, grant.ID)
		if resolveErr != nil {
			_ = failed(stageCredential, resolveErr)
			writeClientErr(explainCredentialError(resolveErr))
			return
		}
		authMethods, sshUser, wipeAuth, err = buildSSHAuthMethods(secretPayload, credMeta)
		secretPayload.Wipe()
		if err != nil {
			writeClientErr(failed(stageCredential, err))
			return
		}
		credProvider = string(credMeta.Provider)
	}
	if wipeAuth != nil {
		defer wipeAuth()
	}

	addr := net.JoinHostPort(target.Hostname, strconv.Itoa(target.Port))
	upClient, presentedFingerprint, err := dialTarget(context.Background(), nil, addr, ssh.ClientConfig{User: sshUser, Auth: authMethods, Timeout: 10 * time.Second}, target.HostKeyFingerprint)
	if issuedCert != nil {
		issuedCert.Wipe()
	}
	if wipeAuth != nil {
		wipeAuth()
	}
	if err != nil {
		_ = failed(stageSignIn, err, "host_key", presentedFingerprint)
		writeClientErr(explainSSHError(err, target))
		return
	}
	defer upClient.Close()

	upSession, err := upClient.NewSession()
	if err != nil {
		writeClientErr(failed(stageSession, err))
		return
	}
	defer upSession.Close()

	startRemote, remoteStage := func() error { return upSession.RequestSubsystem(sftpSubsystem) }, stageFiles
	if !fileTransfer {
		startRemote, remoteStage = upSession.Shell, stageShell
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := upSession.RequestPty(termType, rows, cols, modes); err != nil {
			writeClientErr(failed(stageTerminal, err))
			return
		}
	}

	stdinPipe, err := upSession.StdinPipe()
	if err != nil {
		writeClientErr(failed(stageSession, err))
		return
	}
	stdoutPipe, err := upSession.StdoutPipe()
	if err != nil {
		writeClientErr(failed(stageSession, err))
		return
	}
	stderrPipe, err := upSession.StderrPipe()
	if err != nil {
		writeClientErr(failed(stageSession, err))
		return
	}

	title = fmt.Sprintf("Sliprail %s: %s -> %s (%s)", title, user.Email, target.Name, target.Environment)
	recorder, recordingKey, err := StartRecording(g.pam, g.cfg.RecordingsDir, sessionID, title, cols, rows, g.cfg.MaxRecordingBytes)
	if err != nil {
		writeClientErr(failed(stageRecording, err))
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
		writeClientErr(failed(stageDatabase, err))
		return
	}

	if err := startRemote(); err != nil {
		recPath, _, _, _ := recorder.Close()
		if recPath != "" {
			_ = os.Remove(recPath)
		}
		_ = g.pam.FinalizeSession(context.Background(), sessionID, pam.SessionFailed, "", "", 0, 0, "system", err.Error())
		writeClientErr(failed(remoteStage, err))
		return
	}

	bannerText := g.formattedSessionBanner(target.Name, grant.ID)
	idleTimeout := EffectiveIdleTimeout(g.cfg.SSHIdleTimeout, target.IdleTimeoutMinutes)
	startDetails := map[string]any{
		"protocol":                       "ssh",
		"client_mode":                    clientMode,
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
	if bannerText != "" {
		_ = recorder.WriteMarker("Legal notice shown (ISM-0408)")
		_ = recorder.WriteOutput([]byte(bannerText))
		if !fileTransfer { // sftp and scp have already shown it while signing in
			_, _ = io.WriteString(clientCh, bannerText)
		}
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
		lastOutput   atomic.Int64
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
		_, wErr := stdinPipe.Write(raw)
		return wErr
	}

	broadcaster := NewSessionBroadcaster()
	broadcaster.Resize(cols, rows)

	terminate := func(status pam.SessionStatus, actorEmail, reason string) {
		banner := ""
		ending.Run(func() {
			termMu.Lock()
			finalStatus = status
			termBy = actorEmail
			termReason = reason
			termMu.Unlock()
			_ = upClient.Close()

			if status == pam.SessionKilled || status == pam.SessionExpired {
				banner = formatTerminationBanner(actorEmail, reason)
				safeReason := strings.TrimSpace(sanitiseTerminalText(reason))
				_ = recorder.WriteOutput([]byte(banner))
				_ = recorder.WriteMarker(fmt.Sprintf("%s: %s", status, safeReason))
				broadcaster.PublishOutput([]byte(banner))
			}
			broadcaster.Close(string(status), reason)
		}, func() {
			_, _ = io.WriteString(notify, banner)
			_ = clientCh.Close()
		}, func() {
			sessCancel()
			_ = clientSSHConn.Close()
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
		go func() { _, _ = notify.Write([]byte(banner)) }()
	})
	if current, _, err := g.pam.ValidateActiveGrant(context.Background(), grant.ID, user.ID); err != nil {
		// Access ended while the session was being set up, before the kill switch could find it.
		terminate(pam.SessionKilled, "system:grant", "Access ended while connecting: "+err.Error())
	} else if expTime, err := store.ParseTime(current.ExpiresAt); err == nil {
		armExpiryTimer(expTime)
	}

	guard := NewCommandGuard(g.pam, g.audit, recorder, audit.Entry{
		ActorID: user.ID, ActorEmail: user.Email, ActorRole: string(user.Role), TargetID: target.ID, TargetName: target.Name,
		SessionID: sessionID, GrantID: grant.ID, ClientIP: clientIP,
		Details: map[string]any{"client_mode": clientMode},
	}, target.EAMTier)
	guard.OnFailure(func() {
		terminate(pam.SessionKilled, "system:policy", "Commands could not be checked and logged, so the session was ended")
	})
	guard.Resize(cols, rows)

	// Forward window resize events to upstream PTY.
	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case sz := <-resizeCh:
				_ = upSession.WindowChange(sz[1], sz[0])
				guard.Resize(sz[0], sz[1])
				_ = recorder.WriteResize(sz[0], sz[1])
				broadcaster.Resize(sz[0], sz[1])
			}
		}
	}()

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
								Details:    map[string]any{"client_mode": clientMode},
							})
						}
						terminate(pam.SessionExpired, "system:idle-timeout", "Idle timeout: no activity for "+pam.PlainDuration(idleTimeout))
						return
					}
				}
			}
		}()
	}

	// Periodic upstream SSH keepalive.
	if g.cfg.SSHKeepaliveInterval > 0 {
		go func() {
			ticker := time.NewTicker(g.cfg.SSHKeepaliveInterval)
			defer ticker.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-ticker.C:
					if _, _, kaErr := upClient.SendRequest("keepalive@openssh.com", true, nil); kaErr != nil {
						return
					}
				}
			}
		}()
	}

	var (
		streamWG sync.WaitGroup
		capOnce  sync.Once
	)
	// recordingStopped ends the session. Nothing may continue without being recorded.
	recordingStopped := func(err error) {
		if !errors.Is(err, ErrRecordingSizeCapExceeded) {
			log.Printf("session %s: %v", sessionID, err)
			terminate(pam.SessionKilled, "system:recorder", "The session could not be recorded, so it was ended")
			return
		}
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
				})
			}
			terminate(pam.SessionKilled, "system:recorder", reason)
		})
	}
	pipeOutput := func(src io.Reader, dst io.Writer) {
		defer streamWG.Done()
		buf := make([]byte, 4096)
		for {
			n, readErr := src.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				if !isEchoOfCtrlD(chunk) {
					lastOutput.Store(time.Now().UnixNano())
				}
				if recErr := recorder.WriteOutput(chunk); recErr != nil {
					recordingStopped(recErr)
					return
				}
				guard.ObserveOutput(chunk)
				broadcaster.PublishOutput(chunk)
				_, _ = dst.Write(chunk)
			}
			if readErr != nil {
				return
			}
		}
	}
	if fileTransfer {
		streamWG.Add(1)
		go pipeOutput(stderrPipe, clientCh.Stderr())
		events := &sftpSession{
			guard:  guard,
			active: func() { lastActivity.Store(time.Now().UnixNano()) },
			show: func(text string) error {
				broadcaster.PublishOutput([]byte(text))
				return recorder.WriteOutput([]byte(text))
			},
		}
		relay := newSFTPRelay(target.FileTransfer(), clientCh, stdinPipe, stdoutPipe, events)
		stop := func(err error) {
			var blocked *BlockedCommand
			switch {
			case errors.As(err, &blocked):
				terminate(pam.SessionKilled, "system:policy", blocked.String())
			case errors.Is(err, ErrRecordingSizeCapExceeded):
				recordingStopped(err)
			case errors.Is(err, errSFTPProtocol):
				log.Printf("session %s: %v", sessionID, err)
				terminate(pam.SessionKilled, "system:sftp", "The file transfer could not be checked, so the session was ended")
			default:
				log.Printf("session %s: %v", sessionID, err)
				terminate(pam.SessionKilled, "system:policy", "File transfers could not be checked and logged, so the session was ended")
			}
		}
		relayFiles(relay, clientCh, clientSSHConn, upClient, ending, stop)
		ending.WaitFor(&streamWG)
	} else {
		streamWG.Add(2)
		go pipeOutput(stdoutPipe, clientCh)
		go pipeOutput(stderrPipe, clientCh.Stderr())

		// Native SSH client stdin -> command policy & upstream SSH stdin.
		typed := func(raw []byte) bool {
			blocked, err := guard.Input(raw, writeStdin)
			switch {
			case errors.Is(err, ErrNotSent): // the host has gone
				return false
			case err != nil:
				log.Printf("session %s: %v", sessionID, err)
				terminate(pam.SessionKilled, "system:policy", "Commands could not be checked and logged, so the session was ended")
				return false
			case blocked != nil:
				// Send Ctrl-C in place of Enter, so the command never runs on the remote host.
				_ = writeStdin([]byte{0x03})
				terminate(pam.SessionKilled, "system:policy", blocked.String())
				return false
			}
			return true
		}
		go func() {
			defer sessCancel()
			buf := make([]byte, 4096)
			started, waited, lineOpen := time.Now(), false, false
			for {
				n, readErr := clientCh.Read(buf)
				if n > 0 {
					lastActivity.Store(time.Now().UnixNano())
					if !waited {
						waited = waitForFirstPrompt(buf[:n], started, &lastOutput, clientGone, sessCtx.Done())
					}
					if !typed(append([]byte(nil), buf[:n]...)) {
						return
					}
					lineOpen = buf[n-1] != '\r' && buf[n-1] != '\n'
				}
				if readErr != nil {
					if readErr == io.EOF {
						whole, cut := true, false
						if lineOpen {
							if !waited && guard.endsInCommand() {
								waitForFirstPrompt([]byte{'\r'}, started, &lastOutput, clientGone, sessCtx.Done())
							}
							whole, cut = lastLineIsWhole(clientCh, clientGone, sessCtx.Done())
						}
						if whole && lineOpen && guard.endsInCommand() {
							if lineOpen = false; !typed([]byte{'\r'}) {
								return
							}
						}
						if !cut {
							endOfInput(clientGone, sessCtx.Done(), &lastOutput, guard.atEndOfInput, lineOpen, func(key byte) bool { return typed([]byte{key}) })
						}
					}
					closeStdinOnce()
					_ = upSession.Close()
					return
				}
			}
		}()

		waitErr := upSession.Wait()
		ending.WaitFor(&streamWG)
		sendExitStatus(clientCh, exitCode(waitErr))
	}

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
		g.audit.RecordAfterwards(audit.Entry{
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
				"client_mode":      clientMode,
				"command_count":    guard.Count(),
				"recording_sha256": recSHA,
				"recording_bytes":  recBytes,
				"terminated_by":    by,
			},
		})
		if recPath != "" && recSHA != "" {
			g.audit.RecordAfterwards(audit.Entry{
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

func loadOrCreateBastionHostKey(dbPath string) (ssh.Signer, error) {
	if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		dir := filepath.Dir(dbPath)
		keyPath := filepath.Join(dir, "bastion_host_ed25519")
		if info, err := os.Lstat(keyPath); err == nil {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("bastion host key path %s is not a regular file", keyPath)
			}
			f, oErr := os.Open(keyPath)
			if oErr != nil {
				return nil, fmt.Errorf("open bastion host key: %w", oErr)
			}
			defer f.Close()
			fStat, fsErr := f.Stat()
			if fsErr != nil {
				return nil, fmt.Errorf("stat open bastion host key: %w", fsErr)
			}
			if !fStat.Mode().IsRegular() || !os.SameFile(info, fStat) {
				return nil, fmt.Errorf("bastion host key path %s changed or is not a regular file", keyPath)
			}
			if fStat.Mode().Perm()&0o077 != 0 {
				_ = f.Chmod(0o600)
			}
			const maxBastionKeyBytes = 64 * 1024
			raw, rErr := io.ReadAll(io.LimitReader(f, maxBastionKeyBytes+1))
			if rErr != nil {
				return nil, fmt.Errorf("read bastion host key: %w", rErr)
			}
			defer vault.ZeroBytes(raw)
			if len(raw) > maxBastionKeyBytes {
				return nil, fmt.Errorf("bastion host key file %s exceeds maximum permitted size", keyPath)
			}
			signer, pErr := ssh.ParsePrivateKey(raw)
			if pErr != nil {
				return nil, fmt.Errorf("parse bastion host key: %w", pErr)
			}
			return signer, nil
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat bastion host key: %w", err)
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pemBlock, err := ssh.MarshalPrivateKey(priv, "sliprail-native-ssh-bastion")
		if err != nil {
			return nil, err
		}
		defer vault.ZeroBytes(pemBlock.Bytes)
		pemBytes := pem.EncodeToMemory(pemBlock)
		defer vault.ZeroBytes(pemBytes)
		if mkErr := os.MkdirAll(dir, 0o700); mkErr == nil {
			if tmpFile, cErr := os.CreateTemp(dir, ".bastion-host-*.tmp"); cErr == nil {
				tmpPath := tmpFile.Name()
				_ = tmpFile.Chmod(0o600)
				_, wErr := tmpFile.Write(pemBytes)
				sErr := tmpFile.Sync()
				clErr := tmpFile.Close()
				if wErr == nil && sErr == nil && clErr == nil {
					if rErr := os.Rename(tmpPath, keyPath); rErr != nil {
						_ = os.Remove(tmpPath)
					}
				} else {
					_ = os.Remove(tmpPath)
				}
			}
		}
		return ssh.NewSignerFromKey(priv)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func clampPTYDimension(val, minVal, maxVal int) int {
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}

// sanitiseTermType restricts SSH TERM values to safe ASCII terminfo identifiers,
// preventing control-sequence or path-traversal injection into upstream shells.
func sanitiseTermType(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 64 || strings.Contains(raw, "..") || raw[0] == '-' || raw[0] == '.' {
		return "xterm-256color"
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '+'
		if !ok {
			return "xterm-256color"
		}
	}
	return raw
}

func parsePTYReq(payload []byte) (string, int, int) {
	if len(payload) < 4 {
		return "", 0, 0
	}
	termLen := binary.BigEndian.Uint32(payload[:4])
	if termLen > 256 || uint64(4)+uint64(termLen)+8 > uint64(len(payload)) {
		return "", 0, 0
	}
	term := sanitiseTermType(string(payload[4 : 4+termLen]))
	rawCols := binary.BigEndian.Uint32(payload[4+termLen : 4+termLen+4])
	rawRows := binary.BigEndian.Uint32(payload[4+termLen+4 : 4+termLen+8])
	cols := clampPTYDimension(int(min(rawCols, 400)), 20, 400)
	rows := clampPTYDimension(int(min(rawRows, 200)), 8, 200)
	return term, cols, rows
}

func parseWindowChange(payload []byte) (int, int) {
	if len(payload) < 8 {
		return 0, 0
	}
	rawCols := binary.BigEndian.Uint32(payload[:4])
	rawRows := binary.BigEndian.Uint32(payload[4:8])
	if rawCols == 0 || rawRows == 0 {
		return 0, 0
	}
	cols := clampPTYDimension(int(min(rawCols, 400)), 20, 400)
	rows := clampPTYDimension(int(min(rawRows, 200)), 8, 200)
	return cols, rows
}
