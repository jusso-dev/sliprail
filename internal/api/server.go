package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// ExtraRouteRegistrar allows gateway, compliance, and web UI packages to attach routes
// to the primary HTTP mux with access to Sliprail's auth and RBAC middleware.
type ExtraRouteRegistrar func(mux *http.ServeMux, s *Server)

// Server wires Sliprail's REST API, authentication middleware, and security headers.
type Server struct {
	Cfg    *config.Config
	Store  *store.Store
	Audit  *audit.Logger
	Auth   *auth.Service
	Broker *broker.Broker
	PAM    *pam.Service

	mux        *http.ServeMux
	recordings recordingsUsage
	archives   atomic.Int32 // archives of the audit log that are being made or sent
	handler    http.Handler

	setupMu    sync.Mutex // for what logWithoutAdministrator has written
	setupSince time.Time
	setupLines int
}

// NewServer creates the HTTP API server and registers all core routes.
func NewServer(
	cfg *config.Config,
	st *store.Store,
	auditLog *audit.Logger,
	authSvc *auth.Service,
	credBroker *broker.Broker,
	pamSvc *pam.Service,
	registrars ...ExtraRouteRegistrar,
) *Server {
	s := &Server{
		Cfg:    cfg,
		Store:  st,
		Audit:  auditLog,
		Auth:   authSvc,
		Broker: credBroker,
		PAM:    pamSvc,
		mux:    http.NewServeMux(),
	}

	// Ensure disabling any user immediately revokes their active JIT grants and live SSH/RDP sessions.
	if authSvc != nil && pamSvc != nil {
		authSvc.SetOnUserDisabled(func(ctx context.Context, userID, actorEmail, reason string) {
			pamSvc.RevokeAllForUser(ctx, userID, actorEmail, reason)
		})
	}
	// Access that was approved for one account does not carry over to another one in the same stored credential.
	if credBroker != nil && pamSvc != nil {
		credBroker.OnAccountChange(func(ctx context.Context, tx *sql.Tx, actor broker.ActorContext, credentialID, what string) (int, func(), error) {
			ended, finish, err := pamSvc.CredentialChanged(ctx, tx, credentialID, what)
			if err != nil {
				return 0, nil, err
			}
			by := &auth.User{ID: actor.UserID, Email: actor.Email, Role: auth.Role(actor.Role)}
			return ended, func() { finish(ctx, by, actor.ClientIP) }, nil
		})
	}
	// Automatically add ephemeral OpenSSH User CA certificate serials to the KRL when sessions are killed or grants revoked.
	if credBroker != nil && pamSvc != nil {
		pamSvc.SetCertRevocationHook(func(ctx context.Context, actor *auth.User, clientIP, sessionID, grantID, reason string) {
			act := broker.ActorContext{ClientIP: clientIP}
			if actor != nil {
				act.UserID = actor.ID
				act.Email = actor.Email
				act.Role = string(actor.Role)
			}
			if sessionID != "" {
				_, _ = credBroker.RevokeSSHCertsForSession(ctx, act, sessionID, reason)
			}
			if grantID != "" {
				_, _ = credBroker.RevokeSSHCertsForGrant(ctx, act, grantID, reason)
			}
		})
	}

	s.registerCoreRoutes()
	for _, reg := range registrars {
		if reg != nil {
			reg(s.mux, s)
		}
	}

	var h http.Handler = s.mux
	h = auth.CSRFOriginCheck(cfg.BaseURL)(h)
	h = securityHeadersMiddleware(cfg, h)
	h = auth.TrustProxyMiddlewareWithCIDRs(cfg.TrustProxy, cfg.TrustedProxyCIDRs)(h)
	s.handler = h
	return s
}

type requestIDCtxKey struct{}

// RequestIDFromContext extracts the per-request correlation ID attached by middleware.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// ServeHTTP satisfies http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// RequireAuth wraps a handler with session authentication.
func (s *Server) RequireAuth(h http.HandlerFunc) http.Handler {
	return s.Auth.RequireAuth(h)
}

// RequireRoles wraps a handler with session authentication and role enforcement.
func (s *Server) RequireRoles(roles []auth.Role, h http.HandlerFunc) http.Handler {
	return s.Auth.RequireAuth(s.Auth.RequireRoles(roles...)(h))
}

func (s *Server) registerCoreRoutes() {
	// Health & Observability probes
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /healthz/audit", s.handleHealthzAudit)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.Handle("GET /api/v1/openapi.yaml", s.RequireAuth(s.handleOpenAPISpec))
	s.mux.Handle("GET /api/v1/licences", s.RequireAuth(handleLicences)) // it says which versions are inside, so not for everyone

	// Authentication
	s.mux.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLocalLogin)
	s.mux.HandleFunc("POST /api/v1/auth/demo", s.handleDemoLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)
	s.mux.Handle("POST /api/v1/auth/logout", s.RequireAuth(s.handleLogout))
	s.mux.Handle("GET /api/v1/auth/me", s.RequireAuth(s.handleMe))
	s.mux.Handle("POST /api/v1/auth/change-password", s.RequireAuth(s.handleChangeOwnPassword))
	s.mux.Handle("GET /api/v1/auth/sessions", s.RequireAuth(s.handleListOwnSessions))
	s.mux.Handle("DELETE /api/v1/auth/sessions/{id}", s.RequireAuth(s.handleRevokeOwnSession))
	s.mux.Handle("POST /api/v1/auth/mfa/enroll", s.RequireAuth(s.handleMFAEnroll))
	s.mux.Handle("POST /api/v1/auth/mfa/confirm", s.RequireAuth(s.handleMFAConfirm))
	s.mux.Handle("POST /api/v1/auth/mfa/disable", s.RequireAuth(s.handleMFADisable))

	// Dashboard & System Emergency Freeze
	s.mux.Handle("GET /api/v1/dashboard/summary", s.RequireAuth(s.handleDashboardSummary))
	s.mux.Handle("GET /api/v1/dashboard/analytics", s.RequireAuth(s.handleDashboardAnalytics))
	s.mux.Handle("GET /api/v1/system/freeze", s.RequireAuth(s.handleGetFreeze))
	s.mux.Handle("POST /api/v1/system/freeze", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleEnableFreeze))
	s.mux.Handle("POST /api/v1/system/unfreeze", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleLiftFreeze))

	// Targets
	s.mux.Handle("GET /api/v1/targets", s.RequireAuth(s.handleListTargets))
	s.mux.Handle("GET /api/v1/targets/export", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleExportTargets))
	s.mux.Handle("POST /api/v1/targets/import", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleImportTargets))
	s.mux.Handle("GET /api/v1/targets/{id}", s.RequireAuth(s.handleGetTarget))
	s.mux.Handle("POST /api/v1/targets", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleCreateTarget))
	s.mux.Handle("PUT /api/v1/targets/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleUpdateTarget))
	s.mux.Handle("POST /api/v1/targets/{id}/maintenance", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleTargetMaintenance))
	s.mux.Handle("DELETE /api/v1/targets/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleDeleteTarget))

	// Credentials & Ephemeral SSH User CA (metadata/public key only; private secrets never returned)
	s.mux.Handle("GET /api/v1/credentials", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleListCredentials))
	s.mux.Handle("POST /api/v1/credentials", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleCreateCredential))
	s.mux.Handle("POST /api/v1/credentials/generate-ssh-key", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleGenerateSSHKey))
	s.mux.Handle("POST /api/v1/credentials/{id}/rotate", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleRotateCredential))
	s.mux.Handle("POST /api/v1/credentials/{id}/test", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleTestCredential))
	s.mux.Handle("DELETE /api/v1/credentials/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleDeleteCredential))
	s.mux.Handle("GET /api/v1/ssh-ca/public-key", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleGetSSHCAPublicKey))
	s.mux.Handle("GET /api/v1/ssh-ca/certificates", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleListSSHCACertificates))
	s.mux.Handle("GET /api/v1/ssh-ca/revocations", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleListSSHCARevocations))
	s.mux.Handle("POST /api/v1/ssh-ca/revocations", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleRevokeSSHCACert))
	s.mux.Handle("POST /api/v1/ssh-ca/init", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleInitSSHCA))
	s.mux.Handle("POST /api/v1/ssh-ca/rotate", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleRotateSSHCA))

	// JIT Access Requests
	s.mux.Handle("GET /api/v1/requests", s.RequireAuth(s.handleListRequests))
	s.mux.Handle("GET /api/v1/requests/export", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleExportRequests))
	s.mux.Handle("POST /api/v1/requests", s.RequireAuth(s.handleCreateRequest))
	s.mux.Handle("POST /api/v1/requests/break-glass", s.RequireAuth(s.handleInvokeBreakGlass))
	s.mux.Handle("POST /api/v1/requests/bulk-decision", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleBulkRequestDecision))
	s.mux.Handle("GET /api/v1/requests/{id}", s.RequireAuth(s.handleGetRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/approve", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleApproveRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/deny", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleDenyRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/cancel", s.RequireAuth(s.handleCancelRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/revoke", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleRevokeRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/extend", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleExtendRequest))
	s.mux.Handle("POST /api/v1/requests/{id}/review-break-glass", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleReviewBreakGlass))
	s.mux.Handle("POST /api/v1/requests/{id}/cli-ticket", s.RequireAuth(s.handleIssueCLITicket))
	s.mux.HandleFunc("POST /api/v1/cli-tickets/verify", s.handleVerifyCLITicket)

	// Sessions, Command Forensics & Kill Switch
	s.mux.Handle("GET /api/v1/sessions", s.RequireAuth(s.handleListSessions))
	s.mux.Handle("GET /api/v1/sessions/export", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleExportSessions))
	s.mux.Handle("GET /api/v1/sessions/{id}", s.RequireAuth(s.handleGetSession))
	s.mux.Handle("GET /api/v1/sessions/{id}/commands", s.RequireAuth(s.handleListSessionCommands))
	s.mux.Handle("GET /api/v1/sessions/{id}/commands/export", s.RequireAuth(s.handleExportSessionCommands))
	s.mux.Handle("GET /api/v1/sessions/{id}/notes", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleListSessionNotes))
	s.mux.Handle("POST /api/v1/sessions/{id}/notes", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleAddSessionNote))
	s.mux.Handle("POST /api/v1/sessions/{id}/kill", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAdmin}, s.handleKillSession))
	s.mux.Handle("GET /api/v1/commands/search", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleSearchCommands))
	s.mux.Handle("GET /api/v1/policies/commands", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleListCommandPolicies))
	s.mux.Handle("GET /api/v1/policies/commands/export", s.RequireRoles([]auth.Role{auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin}, s.handleExportCommandPolicies))
	s.mux.Handle("POST /api/v1/policies/commands/import", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleImportCommandPolicies))
	s.mux.Handle("POST /api/v1/policies/commands", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleCreateCommandPolicy))
	s.mux.Handle("DELETE /api/v1/policies/commands/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleDeleteCommandPolicy))

	// Tamper-evident Audit Log
	s.mux.Handle("GET /api/v1/audit", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleListAudit))
	s.mux.Handle("GET /api/v1/audit/verify", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleApprover, auth.RoleAuditor}, s.handleVerifyAudit))
	s.mux.Handle("GET /api/v1/audit/checkpoint", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleAuditCheckpoint))
	s.mux.Handle("GET /api/v1/audit/archive", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleAuditArchive))
	s.mux.Handle("GET /api/v1/audit/export", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleExportAudit))

	// User Management, Offboarding & Scoped Automation API Tokens
	s.mux.Handle("GET /api/v1/users", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleListUsers))
	s.mux.Handle("POST /api/v1/users", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleCreateUser))
	s.mux.Handle("PATCH /api/v1/users/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleUpdateUser))
	s.mux.Handle("POST /api/v1/users/{id}/revoke-sessions", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleRevokeUserSessions))
	s.mux.Handle("POST /api/v1/users/{id}/reset-password", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleResetUserPassword))
	s.mux.Handle("POST /api/v1/users/{id}/unlock", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleUnlockUser))
	s.mux.Handle("GET /api/v1/access-reviews", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleListAccessReviews))
	s.mux.Handle("POST /api/v1/access-reviews/revalidate", s.RequireRoles([]auth.Role{auth.RoleAdmin}, s.handleRevalidateAccess))
	s.mux.Handle("GET /api/v1/tokens", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleListAPITokens))
	s.mux.Handle("POST /api/v1/tokens", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleCreateAPIToken))
	s.mux.Handle("DELETE /api/v1/tokens/{id}", s.RequireRoles([]auth.Role{auth.RoleAdmin, auth.RoleAuditor}, s.handleRevokeAPIToken))
}

func isSafeRequestID(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func securityHeadersMiddleware(cfg *config.Config, next http.Handler) http.Handler {
	enableHSTS := cfg != nil && (cfg.CookieSecure || strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BaseURL)), "https://"))
	const (
		defaultCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
		// reportCSP pins the exact SHA-256 hash of the printable compliance report's print button listener
		// so zero 'unsafe-inline' scripts can execute even in a self-contained HTML compliance export.
		reportCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-FQTmQh5Ri6gv+nWQlX81gqSny82OfBP6le6un9BFHK4='; img-src 'self' data:; font-src data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !isSafeRequestID(reqID) {
			reqID = uuid.NewString()
		}
		w.Header().Set("X-Request-ID", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.URL.Path == "/api/v1/compliance/export" && strings.EqualFold(r.URL.Query().Get("format"), "html") {
			w.Header().Set("Content-Security-Policy", reportCSP)
		} else {
			w.Header().Set("Content-Security-Policy", defaultCSP)
		}
		if enableHSTS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		ctx := context.WithValue(r.Context(), requestIDCtxKey{}, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WriteJSON serialises payload as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError returns a structured JSON error payload.
func WriteError(w http.ResponseWriter, status int, msg string) {
	if store.DiskFullText(msg) { // it can come from anything that saves something
		msg = store.DiskFullMessage
	}
	if strings.Contains(msg, store.DiskFullMessage) {
		status = http.StatusInsufficientStorage
	}
	WriteJSON(w, status, map[string]string{"error": msg})
}

// DecodeJSON parses a single JSON request value with a 1 MiB body guard,
// rejecting trailing concatenated JSON payloads (JSON smuggling).
func DecodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON value")
	}
	return nil
}

// DecodeOptionalJSON parses an optional single JSON body; empty bodies succeed while malformed JSON fails.
func DecodeOptionalJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	err := DecodeJSON(r, dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func mapDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pam.ErrTargetNotFound), errors.Is(err, pam.ErrRequestNotFound), errors.Is(err, pam.ErrSessionNotFound), errors.Is(err, pam.ErrPolicyNotFound), errors.Is(err, broker.ErrNotFound):
		WriteError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pam.ErrSelfApproval), errors.Is(err, pam.ErrForbidden), errors.Is(err, pam.ErrOutsideAccessWindow), errors.Is(err, pam.ErrSourceIPNotAllowed), errors.Is(err, pam.ErrPrincipalNotAllowed), errors.Is(err, pam.ErrNotTargetApprover), errors.Is(err, pam.ErrExtensionNeedsTwo), errors.Is(err, pam.ErrGrantNotYetActive):
		WriteError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pam.ErrSystemFrozen):
		WriteError(w, http.StatusLocked, err.Error())
	case errors.Is(err, pam.ErrInvalidState), errors.Is(err, pam.ErrTargetChanged), errors.Is(err, pam.ErrGrantInvalid), errors.Is(err, pam.ErrAlreadyApprovedByUser), errors.Is(err, broker.ErrCredentialInUse), errors.Is(err, broker.ErrCredentialChanged):
		WriteError(w, http.StatusConflict, err.Error())
	default:
		WriteError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) PingContext(ctx context.Context) error {
	return s.Store.Ping(ctx)
}
