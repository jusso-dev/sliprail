package rdp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
)

// LaunchTicket represents an ephemeral, HMAC-signed RDP gateway launch ticket.
// Raw RDP credentials are NEVER placed into the ticket or .rdp file; the RDP gateway daemon
// redeems the token server-side to inject vaulted credentials into the upstream RDP handshake.
type LaunchTicket struct {
	TicketID           string `json:"ticket_id"`
	SessionID          string `json:"session_id"`
	GrantID            string `json:"grant_id"`
	TargetID           string `json:"target_id"`
	TargetName         string `json:"target_name"`
	GatewayHost        string `json:"gateway_host"`
	GatewayAdapter     string `json:"gateway_adapter"`
	TargetHostname     string `json:"target_hostname"`
	TargetPort         int    `json:"target_port"`
	Principal          string `json:"principal"`
	IssuedAt           string `json:"issued_at"`
	ExpiresAt          string `json:"expires_at"`
	LaunchToken        string `json:"launch_token"`
	RDPDescriptor      string `json:"rdp_descriptor"`
	CredentialInjected bool   `json:"credential_injected"`
	Notice             string `json:"notice"`
}

// BrokeredConnection is the internal server-to-gateway payload returned only when
// an authorised RDP gateway daemon (such as Apache Guacamole guacd or IronRDP proxy) redeems a ticket.
type BrokeredConnection struct {
	SessionID      string `json:"session_id"`
	TargetHostname string `json:"target_hostname"`
	TargetPort     int    `json:"target_port"`
	Username       string `json:"username"`
	Domain         string `json:"domain,omitempty"`
	Password       string `json:"password"`
	ExpiresAt      string `json:"expires_at"`
	RecordVideo    bool   `json:"record_video"`
}

// GatewayAdapter defines the pluggable RDP gateway interface so organisations can connect
// Apache Guacamole (guacd), IronRDP WebSocket proxy, or a sovereign Windows RD Gateway.
type GatewayAdapter interface {
	Name() string
	Mode() string
	SupportsBrowserStreaming() bool
	BuildDescriptor(ticket LaunchTicket) string
}

// NativeBrokerAdapter is the built-in MVP adapter that mints signed ephemeral launch tickets
// and .rdp connection descriptors pointing to Sliprail's sovereign RDP gateway endpoint.
type NativeBrokerAdapter struct {
	GatewayHost string
}

func (a *NativeBrokerAdapter) Name() string { return "native-rdp-broker" }
func (a *NativeBrokerAdapter) Mode() string { return "ephemeral-ticket-and-rdp-descriptor" }
func (a *NativeBrokerAdapter) SupportsBrowserStreaming() bool {
	return false
}

func sanitiseRDPField(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(v))
}

func (a *NativeBrokerAdapter) BuildDescriptor(t LaunchTicket) string {
	hostPort := net.JoinHostPort(strings.Trim(sanitiseRDPField(t.TargetHostname), "[]"), strconv.Itoa(t.TargetPort))
	lines := []string{
		fmt.Sprintf("full address:s:%s", hostPort),
		fmt.Sprintf("gatewayhostname:s:%s", sanitiseRDPField(t.GatewayHost)),
		"gatewayusagemethod:i:1",
		"gatewaycredentialssource:i:5",
		"prompt for credentials:i:0",
		"authentication level:i:2",
		"enablecredsspsupport:i:1",
		"redirectclipboard:i:0",
		"redirectdrives:i:0",
		fmt.Sprintf("gatewayaccesstoken:s:%s", sanitiseRDPField(t.LaunchToken)),
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

type pendingTicket struct {
	ticket       LaunchTicket
	userID       string
	credentialID string
	redeemed     bool
	revoked      bool
}

// Service manages RDP JIT launch tickets, server-side credential redemption, and kill-switch revocation.
type Service struct {
	cfg           *config.Config
	audit         *audit.Logger
	broker        *broker.Broker
	pam           *pam.Service
	registry      *sshproxy.SessionRegistry
	adapter       GatewayAdapter
	signingKey    []byte
	redeemLimiter *auth.LoginRateLimiter

	mu      sync.Mutex
	tickets map[string]*pendingTicket
}

const maxPendingRDPTickets = 1024

// ErrTooManyRDPTickets indicates the pending unredeemed RDP launch-ticket pool reached its memory ceiling.
var ErrTooManyRDPTickets = errors.New("too many pending unredeemed RDP launch tickets; try again shortly")

// deriveRDPSigningKey derives a domain-separated 32-byte HMAC-SHA256 key from the master vault key
// so RDP launch-ticket MACs never reuse the raw AES-256-GCM credential encryption key.
func deriveRDPSigningKey(vaultKey []byte) []byte {
	if len(vaultKey) == 0 {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		return key
	}
	mac := hmac.New(sha256.New, vaultKey)
	_, _ = mac.Write([]byte("sliprail:rdp:launch-ticket-signing:v1"))
	return mac.Sum(nil)
}

// NewService constructs the RDP gateway brokering service.
func NewService(cfg *config.Config, auditLog *audit.Logger, credBroker *broker.Broker, pamSvc *pam.Service, registry *sshproxy.SessionRegistry, adapter GatewayAdapter) *Service {
	if adapter == nil {
		gwHost := "localhost:8080"
		if u, err := url.Parse(cfg.BaseURL); err == nil && u.Host != "" {
			gwHost = u.Host
		}
		if strings.TrimSpace(cfg.GuacdAddr) != "" {
			adapter = &GuacdAdapter{GatewayHost: gwHost, GuacdAddr: strings.TrimSpace(cfg.GuacdAddr)}
		} else {
			adapter = &NativeBrokerAdapter{GatewayHost: gwHost}
		}
	}
	return &Service{
		cfg:           cfg,
		audit:         auditLog,
		broker:        credBroker,
		pam:           pamSvc,
		registry:      registry,
		adapter:       adapter,
		signingKey:    deriveRDPSigningKey(cfg.VaultKey),
		redeemLimiter: auth.NewLoginRateLimiter(10, 5*time.Minute),
		tickets:       make(map[string]*pendingTicket),
	}
}

// RegisterRoutes attaches RDP launch ticket, Guacamole WebSocket bridge, internal redemption, and architecture endpoints.
func (s *Service) RegisterRoutes(mux *http.ServeMux, srv *api.Server) {
	mux.Handle("GET /api/v1/rdp/architecture", srv.RequireAuth(s.handleArchitecture))
	mux.Handle("POST /api/v1/requests/{id}/rdp-ticket", srv.RequireAuth(s.handleIssueRDPTicket))
	mux.Handle("GET /api/v1/sessions/connect/rdp", srv.RequireAuth(s.handleRDPWebSocket))
	mux.HandleFunc("POST /api/v1/rdp/internal/redeem", s.handleInternalRedeem)
}

// IssueTicket mints a short-lived signed RDP gateway launch ticket for an approved RDP grant.
func (s *Service) IssueTicket(ctx context.Context, user *auth.User, clientIP, grantID string) (LaunchTicket, error) {
	grant, target, err := s.pam.ValidateActiveGrant(ctx, grantID, user.ID)
	if err != nil {
		return LaunchTicket{}, err
	}
	if err := s.pam.ValidateSourceIP(ctx, target, user, grant.ID, clientIP); err != nil {
		return LaunchTicket{}, err
	}
	if target.Protocol != pam.ProtocolRDP {
		return LaunchTicket{}, fmt.Errorf("RDP ticket requires an rdp target, got %s", target.Protocol)
	}
	if target.CredentialID == "" {
		return LaunchTicket{}, errors.New("this target has no stored credential")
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
		return LaunchTicket{}, errors.New("privileged sessions are paused while the required SIEM audit sink is degraded")
	}

	sessionID := uuid.NewString()
	ticketID := uuid.NewString()
	nowStr := store.FormatTime(store.NowUTC())

	gwHost := "localhost:8080"
	if u, err := url.Parse(s.cfg.BaseURL); err == nil && u.Host != "" {
		gwHost = u.Host
	}

	token := s.signLaunchToken(ticketID, sessionID, grant.ID, target.ID, user.Email, grant.ExpiresAt)
	ticket := LaunchTicket{
		TicketID:           ticketID,
		SessionID:          sessionID,
		GrantID:            grant.ID,
		TargetID:           target.ID,
		TargetName:         target.Name,
		GatewayHost:        gwHost,
		GatewayAdapter:     s.adapter.Name(),
		TargetHostname:     target.Hostname,
		TargetPort:         target.Port,
		Principal:          user.Email,
		IssuedAt:           nowStr,
		ExpiresAt:          grant.ExpiresAt,
		LaunchToken:        token,
		CredentialInjected: true,
		Notice:             "The file works only through your organisation's remote desktop gateway, which uses the ticket once to fetch the password. The password is not in the file.",
	}
	ticket.RDPDescriptor = s.adapter.BuildDescriptor(ticket)

	now := store.NowUTC()
	s.mu.Lock()
	for k, existing := range s.tickets {
		if existing.redeemed || existing.revoked {
			delete(s.tickets, k)
			continue
		}
		if exp, parseErr := store.ParseTime(existing.ticket.ExpiresAt); parseErr == nil && now.After(exp) {
			delete(s.tickets, k)
		}
	}
	if len(s.tickets) >= maxPendingRDPTickets {
		s.mu.Unlock()
		return LaunchTicket{}, ErrTooManyRDPTickets
	}
	s.mu.Unlock()

	if _, err := s.pam.CreateSession(ctx, pam.PAMSession{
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
	}); err != nil {
		return LaunchTicket{}, err
	}

	s.mu.Lock()
	for k, existing := range s.tickets {
		if existing.redeemed || existing.revoked {
			delete(s.tickets, k)
			continue
		}
		if exp, parseErr := store.ParseTime(existing.ticket.ExpiresAt); parseErr == nil && now.After(exp) {
			delete(s.tickets, k)
		}
	}
	if len(s.tickets) >= maxPendingRDPTickets {
		s.mu.Unlock()
		_ = s.pam.FinalizeSession(context.Background(), sessionID, pam.SessionKilled, "", "", 0, 0, "system:rdp-gateway", "RDP launch ticket pool capacity reached")
		return LaunchTicket{}, ErrTooManyRDPTickets
	}
	s.tickets[token] = &pendingTicket{
		ticket:       ticket,
		userID:       user.ID,
		credentialID: target.CredentialID,
	}
	s.mu.Unlock()

	if s.registry != nil {
		s.registry.Register(sessionID, grant.ID, func(actorEmail, reason string, expired bool) {
			defer s.registry.Unregister(sessionID)
			s.mu.Lock()
			if pt, ok := s.tickets[token]; ok {
				pt.revoked = true
			}
			s.mu.Unlock()
			status := pam.SessionKilled
			if expired {
				status = pam.SessionExpired
			}
			_ = s.pam.FinalizeSession(context.Background(), sessionID, status, "", "", 0, 0, actorEmail, reason)
		})
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "session.rdp_ticket_issued",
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
				"ticket_id":       ticketID,
				"gateway_adapter": s.adapter.Name(),
				"expires_at":      grant.ExpiresAt,
			},
		})
	}
	return ticket, nil
}

// RedeemTicket is invoked internally by an RDP gateway daemon (guacd/IronRDP bridge) to exchange
// a one-time launch token for server-side brokered RDP credentials without ever exposing them to the operator.
func (s *Service) RedeemTicket(ctx context.Context, launchToken string) (*BrokeredConnection, error) {
	s.mu.Lock()
	pt, ok := s.tickets[launchToken]
	if !ok {
		s.mu.Unlock()
		return nil, errors.New("unknown or expired RDP launch token")
	}
	if pt.revoked {
		s.mu.Unlock()
		return nil, errors.New("RDP launch token has been revoked by kill switch")
	}
	if pt.redeemed {
		s.mu.Unlock()
		return nil, errors.New("RDP launch token has already been redeemed")
	}
	exp, err := store.ParseTime(pt.ticket.ExpiresAt)
	if err != nil || time.Now().UTC().After(exp) {
		pt.revoked = true
		s.mu.Unlock()
		return nil, errors.New("RDP launch token has expired")
	}
	pt.redeemed = true
	t := pt.ticket
	userID := pt.userID
	credID := pt.credentialID
	s.mu.Unlock()

	// Re-verify SIEM sink health so raw RDP credentials are not released if the required
	// external SIEM sink degraded between launch-ticket issuance and gateway redemption.
	if s.cfg.AuditSinkRequired && s.audit != nil && s.audit.IsSinkDegraded() {
		return nil, errors.New("privileged sessions are paused while the required SIEM audit sink is degraded")
	}

	// Re-verify grant, emergency freeze (honouring BlockBreakGlass), target maintenance status,
	// principal allowlist, and user enabled status before releasing raw credentials.
	if s.pam != nil {
		if userID != "" {
			if _, _, vErr := s.pam.ValidateActiveGrant(ctx, t.GrantID, userID); vErr != nil {
				return nil, fmt.Errorf("RDP launch token no longer authorised: %w", vErr)
			}
		} else {
			freeze, fErr := s.pam.GetFreezeState(ctx)
			if fErr != nil {
				return nil, fmt.Errorf("verify freeze state: %w", fErr)
			}
			if freeze.Frozen {
				return nil, fmt.Errorf("%w: %s", pam.ErrSystemFrozen, freeze.Reason)
			}
		}
	}

	payload, meta, err := s.broker.Resolve(ctx, broker.ActorContext{
		Email: t.Principal,
		Role:  "rdp-gateway",
	}, credID, broker.Destination{TargetID: t.TargetID, TargetName: t.TargetName, Host: t.TargetHostname, Port: t.TargetPort}, t.SessionID, t.GrantID)
	if err != nil {
		return nil, err
	}
	defer payload.Wipe()

	user := payload.Username
	if user == "" {
		user = meta.Username
	}
	return &BrokeredConnection{
		SessionID:      t.SessionID,
		TargetHostname: t.TargetHostname,
		TargetPort:     t.TargetPort,
		Username:       user,
		Domain:         payload.Domain,
		Password:       string(payload.Password),
		ExpiresAt:      t.ExpiresAt,
		RecordVideo:    true,
	}, nil
}

func (s *Service) handleArchitecture(w http.ResponseWriter, _ *http.Request) {
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"adapter":                    s.adapter.Name(),
		"mode":                       s.adapter.Mode(),
		"supports_browser_streaming": s.adapter.SupportsBrowserStreaming(),
		"supported_backends": []map[string]string{
			{
				"name":   "native-rdp-broker",
				"status": "active",
				"notes":  "Issues single-use tickets and .rdp files for a gateway that you supply. Needs SLIPRAIL_RDP_GATEWAY_SECRET.",
			},
			{
				"name":   "guacd-websocket-bridge",
				"status": "adapter-ready",
				"notes":  "Opens and records remote desktops in the browser through your own guacd. Needs SLIPRAIL_GUACD_ADDR.",
			},
			{
				"name":   "ironrdp-gateway",
				"status": "adapter-ready",
				"notes":  "Not included. An IronRDP gateway could use the same tickets.",
			},
		},
	})
}

func (s *Service) handleIssueRDPTicket(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if strings.TrimSpace(s.cfg.RDPGatewaySecret) == "" {
		// Without the secret no gateway can redeem a ticket, so handing one out would only waste the operator's time.
		api.WriteError(w, http.StatusServiceUnavailable, "this server has no remote desktop gateway that accepts tickets (set SLIPRAIL_RDP_GATEWAY_SECRET)")
		return
	}
	ticket, err := s.IssueTicket(r.Context(), user, auth.ClientIP(r), r.PathValue("id"))
	if err != nil {
		status := http.StatusBadRequest
		switch {
		case errors.Is(err, pam.ErrForbidden),
			errors.Is(err, pam.ErrPrincipalNotAllowed),
			errors.Is(err, pam.ErrSourceIPNotAllowed),
			errors.Is(err, pam.ErrOutsideAccessWindow),
			errors.Is(err, pam.ErrGrantNotYetActive):
			status = http.StatusForbidden
		case errors.Is(err, pam.ErrSystemFrozen):
			status = http.StatusLocked
		case errors.Is(err, pam.ErrRequestNotFound):
			status = http.StatusNotFound
		case errors.Is(err, pam.ErrGrantInvalid):
			status = http.StatusConflict
		case errors.Is(err, ErrTooManyRDPTickets):
			status = http.StatusTooManyRequests
		}
		api.WriteError(w, status, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	api.WriteJSON(w, http.StatusOK, map[string]any{"ticket": ticket})
}

func (s *Service) handleInternalRedeem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	secret := strings.TrimSpace(s.cfg.RDPGatewaySecret)
	if secret == "" {
		api.WriteError(w, http.StatusServiceUnavailable, "internal RDP gateway redemption is disabled (set SLIPRAIL_RDP_GATEWAY_SECRET)")
		return
	}
	clientIP := auth.ClientIP(r)
	rateKey := "rdp_redeem:" + auth.AddressKey(clientIP)
	if s.redeemLimiter != nil {
		if ok, retryAfter := s.redeemLimiter.Allow(rateKey); !ok {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			api.WriteError(w, http.StatusTooManyRequests, "too many failed RDP gateway redemption attempts; try again later")
			return
		}
	}
	provided := strings.TrimSpace(r.Header.Get("X-Sliprail-Gateway-Secret"))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
		if s.redeemLimiter != nil {
			s.redeemLimiter.RecordFailure(rateKey)
		}
		if s.audit != nil {
			s.audit.RecordOften(r.Context(), "", "addresses", clientIP, audit.Entry{
				Action:   "rdp.ticket_redeem_denied",
				Outcome:  "denied",
				Severity: "high",
				ClientIP: clientIP,
				Reason:   "invalid_gateway_secret",
			})
		}
		api.WriteError(w, http.StatusUnauthorized, "invalid gateway secret")
		return
	}
	if s.redeemLimiter != nil {
		s.redeemLimiter.Reset(rateKey)
	}

	token, err := decodeRedeemBody(r)
	if err != nil {
		api.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	conn, err := s.RedeemTicket(r.Context(), token)
	if err != nil {
		if s.audit != nil {
			_, _ = s.audit.Record(r.Context(), audit.Entry{
				Action:     "rdp.ticket_redeem_failed",
				Outcome:    "failed",
				Severity:   "medium",
				ActorEmail: "system:rdp-gateway",
				ActorRole:  "system",
				ClientIP:   auth.ClientIP(r),
				Reason:     err.Error(),
			})
		}
		api.WriteError(w, http.StatusConflict, err.Error())
		return
	}
	if s.audit != nil {
		_, _ = s.audit.Record(r.Context(), audit.Entry{
			Action:     "rdp.ticket_redeemed",
			Outcome:    "success",
			ActorEmail: "system:rdp-gateway",
			ActorRole:  "system",
			SessionID:  conn.SessionID,
			ClientIP:   auth.ClientIP(r),
		})
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"connection": conn})
}

func (s *Service) signLaunchToken(parts ...string) string {
	data, _ := json.Marshal(parts)
	mac := hmac.New(sha256.New, s.signingKey)
	_, _ = mac.Write(data)
	return "slp_rdp_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
