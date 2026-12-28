// Package k8sproxy lets operators use kubectl through Sliprail during an approved grant.
//
// The operator receives a kubeconfig holding a short-lived Sliprail token. Sliprail checks the
// grant on every request, records it, then forwards it with the vaulted cluster token while
// impersonating the operator, so the cluster's own RBAC and audit log see the real person.
package k8sproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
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
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	routePrefix  = "/api/v1/k8s/"
	tokenPrefix  = "slk_"
	defaultGroup = "sliprail-jit-admin"
)

// Service issues kubeconfigs and proxies Kubernetes API requests.
type Service struct {
	cfg      *config.Config
	audit    *audit.Logger
	broker   *broker.Broker
	pam      *pam.Service
	registry *sshproxy.SessionRegistry

	mu       sync.Mutex
	sessions map[string]*session // by session ID
}

type session struct {
	id        string
	tokenHash [sha256.Size]byte
	user      *auth.User
	grantID   string
	target    pam.Target
	upstream  *url.URL
	transport *http.Transport
	started   time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	idleAfter time.Duration

	mu          sync.Mutex
	clusterAuth []byte // vaulted service account token, wiped when the session ends
	commands    int
	saving      sync.Mutex // held from when a request gets its number until it is logged, so that the numbers have no gaps
	idleTimer   *time.Timer
	ended       bool
	execFailed  execFailure
}

// NewService constructs the Kubernetes proxy.
func NewService(cfg *config.Config, auditLog *audit.Logger, credBroker *broker.Broker, pamSvc *pam.Service, registry *sshproxy.SessionRegistry) *Service {
	return &Service{
		cfg:      cfg,
		audit:    auditLog,
		broker:   credBroker,
		pam:      pamSvc,
		registry: registry,
		sessions: make(map[string]*session),
	}
}

// RegisterRoutes attaches the kubeconfig endpoint and the proxy itself.
func (s *Service) RegisterRoutes(mux *http.ServeMux, srv *api.Server) {
	mux.Handle("POST /api/v1/requests/{id}/kubeconfig", srv.RequireAuth(s.handleKubeconfig))
	mux.HandleFunc(routePrefix+"{session}/", s.handleProxy)
}

// KubeconfigResponse carries a ready-to-use kubeconfig for one approved grant.
type KubeconfigResponse struct {
	SessionID  string `json:"session_id"`
	TargetName string `json:"target_name"`
	ExpiresAt  string `json:"expires_at"`
	Filename   string `json:"filename"`
	Kubeconfig string `json:"kubeconfig"`
}

func (s *Service) handleKubeconfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)

	grant, target, err := s.pam.ValidateActiveGrant(ctx, r.PathValue("id"), user.ID)
	if errors.Is(err, pam.ErrSystemFrozen) {
		api.WriteError(w, http.StatusLocked, err.Error())
		return
	}
	if err == nil {
		err = s.pam.ValidateSourceIP(ctx, target, user, grant.ID, clientIP)
	}
	if err != nil {
		api.WriteError(w, http.StatusForbidden, err.Error())
		return
	}
	if target.Protocol != pam.ProtocolKubernetes {
		api.WriteError(w, http.StatusBadRequest, "kubeconfigs apply only to kubernetes targets")
		return
	}
	if target.CredentialID == "" {
		api.WriteError(w, http.StatusConflict, "this target has no Kubernetes token in the vault; ask an administrator to attach one")
		return
	}
	// kubectl silently drops the token when the server address is not HTTPS.
	if !strings.HasPrefix(strings.ToLower(s.cfg.BaseURL), "https://") {
		api.WriteError(w, http.StatusConflict, "kubectl needs HTTPS; set SLIPRAIL_BASE_URL to an https:// address")
		return
	}
	if s.cfg.AuditSinkRequired && s.audit != nil && s.audit.IsSinkDegraded() {
		api.WriteError(w, http.StatusServiceUnavailable, audit.SessionsPaused)
		return
	}

	// A new kubeconfig replaces the previous one for the same grant.
	s.endWhere(func(ses *session) bool { return ses.grantID == grant.ID && ses.user.ID == user.ID },
		pam.SessionEnded, user.Email, "Replaced by a new kubeconfig")

	ses, token, err := s.open(ctx, user, clientIP, grant, target)
	var conflict *slotError
	if errors.As(err, &conflict) {
		api.WriteError(w, conflict.status, conflict.message)
		return
	}
	if err != nil {
		api.WriteError(w, http.StatusBadGateway, err.Error())
		return
	}

	name := "sliprail-" + target.Name
	api.WriteJSON(w, http.StatusOK, map[string]any{"kubeconfig": KubeconfigResponse{
		SessionID:  ses.id,
		TargetName: target.Name,
		ExpiresAt:  grant.ExpiresAt,
		Filename:   name + ".yaml",
		Kubeconfig: renderKubeconfig(name, s.cfg.BaseURL+routePrefix+ses.id, token, target.Metadata["namespace"]),
	}})
}

type slotError struct {
	status  int
	message string
}

func (e *slotError) Error() string { return e.message }

func (s *Service) open(ctx context.Context, user *auth.User, clientIP string, grant pam.AccessRequest, target pam.Target) (*session, string, error) {
	id := uuid.NewString()
	meta := sshproxy.LiveSessionMeta{
		SessionID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name,
		UserEmail: user.Email, ExpiresAt: grant.ExpiresAt,
	}
	if conflict, ok := s.registry.TryAcquireSessionSlot(meta, target.ExclusiveSession, s.cfg.MaxConcurrentSessions, s.cfg.MaxUserSessions); !ok {
		if conflict.Kind == sshproxy.SlotConflictExclusiveTarget {
			return nil, "", &slotError{http.StatusConflict, fmt.Sprintf("%s allows one session at a time and is in use by %s", target.Name, conflict.Holder.UserEmail)}
		}
		return nil, "", &slotError{http.StatusTooManyRequests, fmt.Sprintf("concurrent session limit reached (%d of %d)", conflict.CurrentCount, conflict.Limit)}
	}
	registered := false
	defer func() {
		if !registered {
			s.registry.ReleaseSessionSlot(target.ID, id)
		}
	}()

	transport, err := newTransport(target)
	if err != nil {
		return nil, "", err
	}
	secret, meta2, err := s.broker.Resolve(ctx, broker.ActorContext{UserID: user.ID, Email: user.Email, Role: string(user.Role), ClientIP: clientIP},
		target.CredentialID, broker.Destination{TargetID: target.ID, TargetName: target.Name, Host: target.Hostname, Port: target.Port}, id, grant.ID)
	if errors.Is(err, broker.ErrHostNotAllowed) {
		return nil, "", err
	}
	if err != nil {
		return nil, "", errors.New("could not read the cluster token from the vault")
	}
	defer secret.Wipe()
	if meta2.Kind != broker.KindKubeToken || len(secret.Token) == 0 {
		return nil, "", errors.New("the credential attached to this target is not a Kubernetes token")
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("generate session token: %w", err)
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	vault.ZeroBytes(raw)

	started := time.Now()
	if _, err := s.pam.CreateSession(ctx, pam.PAMSession{
		ID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: target.Protocol,
		UserID: user.ID, UserEmail: user.Email, ClientIP: clientIP, Status: pam.SessionActive, ExpiresAt: grant.ExpiresAt,
	}); err != nil {
		return nil, "", err
	}

	sesCtx, cancel := context.WithCancel(context.Background())
	ses := &session{
		id: id, tokenHash: sha256.Sum256([]byte(token)), user: user, grantID: grant.ID, target: target,
		upstream:  &url.URL{Scheme: "https", Host: net.JoinHostPort(strings.Trim(target.Hostname, "[]"), strconv.Itoa(target.Port))},
		transport: transport, started: started, ctx: sesCtx, cancel: cancel,
		clusterAuth: append([]byte(nil), secret.Token...),
		idleAfter:   strictestIdleTimeout(s.cfg.SSHIdleTimeout, target.IdleTimeoutMinutes),
	}
	if ses.idleAfter > 0 {
		// Only starting a request counts as activity. An open watch or log stream must not keep the session alive.
		ses.idleTimer = time.AfterFunc(ses.idleAfter, func() {
			s.end(ses, pam.SessionEnded, "system:idle", fmt.Sprintf("No new requests for %s", ses.idleAfter))
		})
	}
	s.mu.Lock()
	s.sessions[id] = ses
	s.mu.Unlock()

	s.registry.RegisterObservable(meta, nil, func(actorEmail, reason string, expired bool) {
		status := pam.SessionKilled
		if expired {
			status = pam.SessionExpired
		}
		s.end(ses, status, actorEmail, reason)
	})
	registered = true
	s.record(ses, clientIP, audit.Entry{Action: "session.started", Outcome: "success", TicketRef: grant.TicketRef})
	return ses, token, nil
}

func (s *Service) endWhere(match func(*session) bool, status pam.SessionStatus, by, reason string) {
	s.mu.Lock()
	var matched []*session
	for _, ses := range s.sessions {
		if match(ses) {
			matched = append(matched, ses)
		}
	}
	s.mu.Unlock()
	for _, ses := range matched {
		s.end(ses, status, by, reason)
	}
}

// end closes a session once: it cancels requests in flight, wipes the cluster token, and records the outcome.
func (s *Service) end(ses *session, status pam.SessionStatus, by, reason string) {
	ses.mu.Lock()
	if ses.ended {
		ses.mu.Unlock()
		return
	}
	ses.ended = true
	if ses.idleTimer != nil {
		ses.idleTimer.Stop()
	}
	vault.ZeroBytes(ses.clusterAuth)
	ses.clusterAuth = nil
	commands := ses.commands
	ses.mu.Unlock()

	ses.cancel()
	ses.transport.CloseIdleConnections()
	s.mu.Lock()
	delete(s.sessions, ses.id)
	s.mu.Unlock()

	if err := s.pam.FinalizeSession(context.Background(), ses.id, status, "", "", 0, commands, by, reason); err != nil {
		log.Printf("warning: could not finalise Kubernetes session %s: %v", ses.id, err)
	}
	s.registry.Unregister(ses.id)
	action := "session.ended"
	if status == pam.SessionExpired {
		action = "session.expired"
	}
	s.record(ses, "", audit.Entry{Action: action, Outcome: "success", Reason: reason, Details: map[string]any{
		"status": string(status), "terminated_by": by, "command_count": commands,
	}})
}

func (s *Service) handleProxy(w http.ResponseWriter, r *http.Request) {
	ses := s.authenticate(r)
	if ses == nil {
		writeStatus(w, http.StatusUnauthorized, "Unauthorized", "this Sliprail kubeconfig is not valid or its session has ended; request a new one")
		return
	}
	clientIP := auth.ClientIP(r)
	grant, target, err := s.pam.ValidateActiveGrant(r.Context(), ses.grantID, ses.user.ID)
	if err == nil {
		err = s.pam.ValidateSourceIP(r.Context(), target, ses.user, grant.ID, clientIP)
	}
	if err != nil {
		writeStatus(w, http.StatusForbidden, "Forbidden", "Sliprail: "+err.Error())
		return
	}
	for name := range r.Header {
		if strings.HasPrefix(name, "Impersonate-") {
			s.refuse(w, ses, clientIP, name+" header", "impersonation is set by Sliprail and cannot be changed (remove --as)")
			return
		}
	}

	path, ok := strings.CutPrefix(r.URL.EscapedPath(), routePrefix+ses.id)
	decoded, err := url.PathUnescape(path)
	if !ok || err != nil || hasDotSegment(decoded) {
		writeStatus(w, http.StatusBadRequest, "BadRequest", "invalid request path")
		return
	}
	allowExec := target.Metadata["allow_exec"] == "true"
	info := parseRequest(r.Method, decoded, r.URL.Query())
	if reason := info.blockReason(allowExec); reason != "" {
		s.refuse(w, ses, clientIP, info.String(), reason)
		return
	}
	protocols := execProtocols(r)
	recordable := info.isExec() && len(protocols) > 0
	if info.isExec() && !recordable && !allowExec {
		if failure, ok := ses.recentExecFailure(); ok {
			writeStatus(w, failure.code, http.StatusText(failure.code), failure.message)
			return
		}
		reason := oldKubectlReason
		if r.Header.Get("Upgrade") == "" {
			reason = noUpgradeReason
		}
		s.refuse(w, ses, clientIP, info.String(), reason)
		return
	}
	// Extensions add their own streaming endpoints, such as a virtual machine console.
	if r.Header.Get("Upgrade") != "" && !recordable && !allowExec {
		s.refuse(w, ses, clientIP, info.String(), "interactive connections are blocked because Sliprail cannot record them")
		return
	}
	if createsTokenSecret(info) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecretBody))
		if err != nil {
			writeStatus(w, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "the secret is too large")
			return
		}
		if mentionsTokenSecret(body) {
			s.refuse(w, ses, clientIP, info.String(), "creating service account token secrets is blocked because the token would outlive this grant")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	if !info.discovery {
		ses.saving.Lock()
	}
	clusterAuth, seq, ok := ses.begin(!info.discovery)
	if !ok {
		if !info.discovery {
			ses.saving.Unlock()
		}
		writeStatus(w, http.StatusUnauthorized, "Unauthorized", "this Sliprail session has ended; request a new one")
		return
	}
	if !info.discovery {
		alert := info.alertReason()
		if recordable {
			alert = "" // recorded in full as a session of its own
		}
		command := pam.PrintableCommand(info.String())
		events := []audit.Entry{ses.event(clientIP, audit.Entry{Action: "session.command", Outcome: "success", Details: map[string]any{"command": command, "seq": seq}})}
		if alert != "" {
			events = append(events, ses.event(clientIP, audit.Entry{Action: "session.command_flagged", Outcome: "success", Severity: "high", Reason: alert,
				Details: map[string]any{"command": command, "verb": info.verb, "path": decoded}}))
		}
		err := s.pam.RecordCommand(r.Context(), ses.id, seq, time.Since(ses.started).Seconds(), info.String(), false, alert != "", alert, events...)
		if err != nil { // it is not sent, so the next one gets its number
			ses.mu.Lock()
			ses.commands--
			ses.mu.Unlock()
		}
		ses.saving.Unlock()
		if err != nil {
			log.Printf("kubernetes proxy: session %s: %v", ses.id, err)
			message := "Sliprail could not record this request, so it was not sent"
			if store.DiskFull(err) {
				message += ". " + store.DiskFullMessage
			}
			writeStatus(w, http.StatusInternalServerError, "InternalError", message)
			return
		}
	}

	group := impersonatedGroup(target)
	if recordable {
		header := http.Header{
			"Authorization":     {"Bearer " + clusterAuth},
			"Impersonate-User":  {ses.user.Email},
			"Impersonate-Group": {group},
			"User-Agent":        {r.UserAgent()},
		}
		s.handleExec(w, r, ses, grant, target, info, protocols, clientIP, decoded, path, header)
		return
	}

	// End the request if the session is killed, as well as when the client disconnects.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(ses.ctx, cancel)()

	proxy := httputil.ReverseProxy{
		Transport:     ses.transport,
		FlushInterval: -1, // logs and watches must arrive as they happen
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = ses.upstream.Scheme
			pr.Out.URL.Host = ses.upstream.Host
			pr.Out.URL.Path = decoded
			pr.Out.URL.RawPath = path
			pr.Out.Host = ses.upstream.Host
			for _, h := range []string{"Cookie", "Origin", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded"} {
				pr.Out.Header.Del(h)
			}
			pr.Out.Header.Set("Authorization", "Bearer "+clusterAuth)
			pr.Out.Header.Set("Impersonate-User", ses.user.Email)
			pr.Out.Header.Set("Impersonate-Group", group)
		},
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if ses.ctx.Err() != nil {
				writeStatus(w, http.StatusUnauthorized, "Unauthorized", "this Sliprail session has ended")
				return
			}
			log.Printf("kubernetes proxy: %s: %v", ses.target.Name, err)
			writeStatus(w, http.StatusBadGateway, "ServiceUnavailable", "Sliprail could not reach the cluster securely; ask an administrator to check the target's address and CA certificate")
		},
	}
	proxy.ServeHTTP(w, r.WithContext(ctx))
}

// maxSecretBody matches the largest request that kube-apiserver accepts.
const maxSecretBody = 3 << 20

const tokenSecretType = "kubernetes.io/service-account-token"

func createsTokenSecret(info requestInfo) bool {
	return info.group == "" && info.resource == "secrets" && !info.readOnly() && !strings.HasPrefix(info.verb, "delete")
}

// mentionsTokenSecret looks for the token secret type in a request body. JSON is decoded first,
// because it can spell the same value with escapes. YAML and protobuf carry it as plain text.
func mentionsTokenSecret(body []byte) bool {
	if bytes.Contains(body, []byte(tokenSecretType)) {
		return true
	}
	var decoded any
	if json.Unmarshal(body, &decoded) != nil {
		return false
	}
	var search func(any) bool
	search = func(v any) bool {
		switch v := v.(type) {
		case string:
			return v == tokenSecretType
		case []any:
			return slices.ContainsFunc(v, search)
		case map[string]any:
			for _, item := range v {
				if search(item) {
					return true
				}
			}
		}
		return false
	}
	return search(decoded)
}

func hasDotSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// authenticate matches both the session ID in the path and the bearer token.
func (s *Service) authenticate(r *http.Request) *session {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") || !strings.HasPrefix(token, tokenPrefix) {
		return nil
	}
	s.mu.Lock()
	ses := s.sessions[r.PathValue("session")]
	s.mu.Unlock()
	// Comparing SHA-256 digests of a random token does not leak anything useful through timing.
	if ses == nil || sha256.Sum256([]byte(token)) != ses.tokenHash {
		return nil
	}
	return ses
}

func (ses *session) begin(counted bool) (clusterAuth string, seq int, ok bool) {
	ses.mu.Lock()
	defer ses.mu.Unlock()
	if ses.ended {
		return "", 0, false
	}
	if counted {
		ses.commands++
	}
	if ses.idleTimer != nil {
		ses.idleTimer.Reset(ses.idleAfter)
	}
	return string(ses.clusterAuth), ses.commands, true
}

func (s *Service) refuse(w http.ResponseWriter, ses *session, clientIP, command, reason string) {
	s.record(ses, clientIP, audit.Entry{Action: "session.k8s_request_refused", Outcome: "refused", Severity: "high", Reason: reason,
		Details: map[string]any{"command": pam.PrintableCommand(command)}})
	writeStatus(w, http.StatusForbidden, "Forbidden", "Sliprail: "+reason)
}

// event is an audit event about this session.
func (ses *session) event(clientIP string, e audit.Entry) audit.Entry {
	e.ActorID, e.ActorEmail, e.ActorRole = ses.user.ID, ses.user.Email, string(ses.user.Role)
	e.TargetID, e.TargetName = ses.target.ID, ses.target.Name
	e.SessionID, e.GrantID, e.ClientIP = ses.id, ses.grantID, clientIP
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	e.Details["protocol"] = string(pam.ProtocolKubernetes)
	return e
}

func (s *Service) record(ses *session, clientIP string, e audit.Entry) {
	if s.audit == nil {
		return
	}
	e = ses.event(clientIP, e)
	if e.Action == "session.ended" || e.Action == "session.expired" {
		s.audit.RecordAfterwards(e)
		return
	}
	_, _ = s.audit.Record(context.Background(), e) // which says so in the server's log if it fails
}

// writeStatus replies with a Kubernetes Status object, which kubectl prints as a readable error.
func writeStatus(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "Status", "apiVersion": "v1", "metadata": map[string]any{},
		"status": "Failure", "message": message, "reason": reason, "code": code,
	})
}

// newTransport verifies the cluster against its own CA certificate when the target has one,
// or against the system's trusted roots.
func newTransport(target pam.Target) (*http.Transport, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if encoded := target.Metadata[pam.MetadataCACertificate]; encoded != "" {
		pem, err := base64.StdEncoding.DecodeString(encoded)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("this target's CA certificate is not valid")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}, nil
}

func strictestIdleTimeout(global time.Duration, targetMinutes int) time.Duration {
	perTarget := time.Duration(targetMinutes) * time.Minute
	if perTarget > 0 && (global <= 0 || perTarget < global) {
		return perTarget
	}
	return global
}

// renderKubeconfig quotes every value as JSON, which is also valid YAML.
func renderKubeconfig(name, server, token, namespace string) string {
	q := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	if namespace == "" {
		namespace = "default"
	}
	return fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %[1]s
clusters:
  - name: %[1]s
    cluster:
      server: %[2]s
users:
  - name: %[1]s
    user:
      token: %[3]s
contexts:
  - name: %[1]s
    context:
      cluster: %[1]s
      user: %[1]s
      namespace: %[4]s
`, q(name), q(server), q(token), q(namespace))
}
