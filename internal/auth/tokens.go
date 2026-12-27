package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	TokenPrefix = "slp_"

	ScopeAuditRead      = "audit:read"
	ScopeComplianceRead = "compliance:read"
	ScopeInventoryRead  = "inventory:read"
	ScopeSessionsRead   = "sessions:read"
)

var validTokenScopes = map[string]bool{
	ScopeAuditRead:      true,
	ScopeComplianceRead: true,
	ScopeInventoryRead:  true,
	ScopeSessionsRead:   true,
}

// APIToken represents metadata for a scoped, read-only automation API token.
// Raw token values are never stored or returned after initial creation.
type APIToken struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Prefix         string   `json:"prefix"`
	Scopes         []string `json:"scopes"`
	CreatedByID    string   `json:"created_by_id"`
	CreatedByEmail string   `json:"created_by_email"`
	CreatedAt      string   `json:"created_at"`
	ExpiresAt      string   `json:"expires_at"`
	LastUsedAt     string   `json:"last_used_at,omitempty"`
	RevokedAt      string   `json:"revoked_at,omitempty"`
}

// CreateAPIToken mints a new strictly read-only, time-limited automation API token (`slp_...`).
// Returns the stored metadata plus the one-time raw secret token.
func (s *Service) CreateAPIToken(ctx context.Context, actor *User, clientIP, name string, scopes []string, expiresInDays int) (APIToken, string, error) {
	if actor == nil || !actor.HasAnyRole(RoleAdmin, RoleAuditor) {
		return APIToken{}, "", errors.New("admin or auditor role required to create automation API tokens")
	}
	name = strings.TrimSpace(name)
	if len([]rune(name)) < 3 || len([]rune(name)) > 128 {
		return APIToken{}, "", errors.New("token name must be between 3 and 128 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return APIToken{}, "", errors.New("token name must not contain control characters")
		}
	}
	if expiresInDays <= 0 {
		expiresInDays = 90
	}
	if expiresInDays > 365 {
		return APIToken{}, "", errors.New("token lifetime cannot exceed 365 days")
	}

	seen := make(map[string]bool)
	var cleanScopes []string
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if !validTokenScopes[sc] {
			return APIToken{}, "", fmt.Errorf("unsupported token scope %q (allowed: audit:read, compliance:read, inventory:read, sessions:read)", sc)
		}
		if !seen[sc] {
			seen[sc] = true
			cleanScopes = append(cleanScopes, sc)
		}
	}
	if len(cleanScopes) == 0 {
		return APIToken{}, "", errors.New("at least one read-only scope is required")
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return APIToken{}, "", fmt.Errorf("generate token entropy: %w", err)
	}
	defer vault.ZeroBytes(rawBytes)
	rawToken := TokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	prefix := rawToken[:12]
	tokenHash := hashToken(rawToken)

	now := store.NowUTC()
	nowStr := store.FormatTime(now)
	expStr := store.FormatTime(now.Add(time.Duration(expiresInDays) * 24 * time.Hour))
	scopesJSON, _ := json.Marshal(cleanScopes)

	tok := APIToken{
		ID:             uuid.NewString(),
		Name:           name,
		Prefix:         prefix,
		Scopes:         cleanScopes,
		CreatedByID:    actor.ID,
		CreatedByEmail: actor.Email,
		CreatedAt:      nowStr,
		ExpiresAt:      expStr,
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO api_tokens (id, name, prefix, token_hash, scopes, created_by_id, created_by_email, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.Name, tok.Prefix, tokenHash, string(scopesJSON), tok.CreatedByID, tok.CreatedByEmail, tok.CreatedAt, tok.ExpiresAt,
	); err != nil {
		return APIToken{}, "", fmt.Errorf("store api token: %w", err)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "token.created",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"token_id":   tok.ID,
				"token_name": tok.Name,
				"prefix":     tok.Prefix,
				"scopes":     cleanScopes,
				"expires_at": tok.ExpiresAt,
			},
		})
	}
	return tok, rawToken, nil
}

// ListAPITokens lists all automation API token metadata ordered newest-first.
func (s *Service) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, prefix, scopes, created_by_id, created_by_email, created_at, expires_at, last_used_at, revoked_at
		FROM api_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	defer rows.Close()

	out := make([]APIToken, 0)
	for rows.Next() {
		var t APIToken
		var scopesJSON string
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &scopesJSON, &t.CreatedByID, &t.CreatedByEmail, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesJSON), &t.Scopes)
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken immediately invalidates a scoped automation API token.
func (s *Service) RevokeAPIToken(ctx context.Context, actor *User, clientIP, id string) error {
	if actor == nil || !actor.HasAnyRole(RoleAdmin, RoleAuditor) {
		return errors.New("admin or auditor role required")
	}
	var name, createdByID string
	err := s.db.QueryRowContext(ctx, `SELECT name, created_by_id FROM api_tokens WHERE id = ?`, id).Scan(&name, &createdByID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("API token not found")
	}
	if err != nil {
		return err
	}
	if actor.Role != RoleAdmin && createdByID != actor.ID {
		return errors.New("auditors may only revoke their own automation tokens")
	}
	nowStr := store.FormatTime(store.NowUTC())
	res, err := s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = ''`, nowStr, id)
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	if n, raErr := res.RowsAffected(); raErr == nil && n == 0 {
		return errors.New("API token is already revoked")
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "token.revoked",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"token_id":   id,
				"token_name": name,
			},
		})
	}
	return nil
}

// AuthenticateAPIToken validates a `slp_...` token hash, expiry, revocation, and owner status.
func (s *Service) AuthenticateAPIToken(ctx context.Context, rawToken string) (*User, []string, error) {
	if !strings.HasPrefix(rawToken, TokenPrefix) {
		return nil, nil, ErrSessionInvalid
	}
	tokenHash := hashToken(rawToken)

	var (
		id, name, scopesJSON, createdByID, createdByEmail, expiresAt, revokedAt string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, scopes, created_by_id, created_by_email, expires_at, revoked_at
		FROM api_tokens WHERE token_hash = ?`, tokenHash,
	).Scan(&id, &name, &scopesJSON, &createdByID, &createdByEmail, &expiresAt, &revokedAt)
	if err != nil {
		return nil, nil, ErrSessionInvalid
	}
	if revokedAt != "" {
		return nil, nil, ErrSessionInvalid
	}
	exp, err := store.ParseTime(expiresAt)
	if err != nil || time.Now().UTC().After(exp) {
		return nil, nil, ErrSessionInvalid
	}
	// If the token's creator account was disabled on offboarding or demoted below admin/auditor,
	// fail closed immediately so demoted operators cannot retain auditor-level automation tokens.
	owner, err := s.GetUserByID(ctx, createdByID)
	if err != nil || !owner.Enabled || !owner.HasAnyRole(RoleAdmin, RoleAuditor) {
		return nil, nil, ErrSessionInvalid
	}

	var scopes []string
	if err := json.Unmarshal([]byte(scopesJSON), &scopes); err != nil || len(scopes) == 0 {
		return nil, nil, ErrSessionInvalid
	}

	nowStr := store.FormatTime(store.NowUTC())
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, nowStr, id)

	principal := &User{
		ID:           "token:" + id,
		Email:        fmt.Sprintf("token:%s (%s)", name, createdByEmail),
		DisplayName:  "API Token: " + name,
		Role:         RoleAuditor,
		AuthProvider: "api_token",
		Enabled:      true,
	}
	return principal, scopes, nil
}

// requiredScopeForAPIRequest maps an HTTP request to its required read-only automation scope.
// Returns "" for any non-GET/HEAD request, WebSocket upgrade, or non-allowlisted endpoint (fail-closed).
func requiredScopeForAPIRequest(r *http.Request) string {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return ""
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return ""
	}
	p := path.Clean(r.URL.Path)
	switch {
	case p == "/api/v1/audit" || p == "/api/v1/audit/verify" || p == "/api/v1/audit/export" || p == "/api/v1/audit/checkpoint" || p == "/api/v1/audit/archive":
		return ScopeAuditRead
	case p == "/api/v1/compliance/summary" || p == "/api/v1/compliance/export" || p == "/api/v1/compliance/posture" || p == "/api/v1/access-reviews" || p == "/api/v1/dashboard/analytics" || p == "/api/v1/requests/export":
		return ScopeComplianceRead
	case p == "/api/v1/targets" || strings.HasPrefix(p, "/api/v1/targets/") || p == "/api/v1/credentials" || p == "/api/v1/policies/commands" || p == "/api/v1/policies/commands/export" || p == "/api/v1/ssh-ca/public-key" || p == "/api/v1/ssh-ca/certificates" || p == "/api/v1/ssh-ca/revocations":
		return ScopeInventoryRead
	case p == "/api/v1/sessions" || p == "/api/v1/commands/search":
		return ScopeSessionsRead
	case strings.HasPrefix(p, "/api/v1/sessions/"):
		// Explicitly exclude WebSocket connect/watch routes even without Upgrade header.
		if strings.HasPrefix(p, "/api/v1/sessions/connect/") || strings.HasSuffix(p, "/watch") || strings.HasSuffix(p, "/evidence-bundle") { // that has the reason in it
			return ""
		}
		return ScopeSessionsRead
	default:
		return ""
	}
}

func hasScope(scopes []string, needed string) bool {
	if needed == "" {
		return false
	}
	for _, sc := range scopes {
		if sc == needed {
			return true
		}
	}
	return false
}
