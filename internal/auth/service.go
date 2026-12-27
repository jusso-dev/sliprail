package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// DemoPassword is the documented password for seeded local demo personas when SLIPRAIL_DEMO_MODE=true.
const DemoPassword = "sliprail-demo"

// DemoPersona describes one built-in demo account for local evaluation and E2E testing.
type DemoPersona struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	Description string `json:"description"`
}

// BuiltinDemoPersonas lists the standard Australian demo personas seeded in demo mode.
var BuiltinDemoPersonas = []DemoPersona{
	{
		Email:       "alice.operator@acme.demo",
		DisplayName: "Alice Nguyen",
		Role:        RoleOperator,
		Description: "Asks for access, then connects.",
	},
	{
		Email:       "bob.approver@acme.demo",
		DisplayName: "Bob Campbell",
		Role:        RoleApprover,
		Description: "Decides on requests, and can end a session.",
	},
	{
		Email:       "carol.admin@acme.demo",
		DisplayName: "Carol Paton",
		Role:        RoleAdmin,
		Description: "Looks after targets, credentials, and people.",
	},
	{
		Email:       "dave.auditor@acme.demo",
		DisplayName: "Dave Morrison",
		Role:        RoleAuditor,
		Description: "Checks recordings, the audit log, and evidence.",
	},
}

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrAccountDisabled    = errors.New("account is disabled")
	ErrAccountLocked      = errors.New("account is temporarily locked due to repeated failed sign-in attempts; wait 15 minutes or ask an administrator to unlock")
	ErrAuthModeDisabled   = errors.New("requested authentication method is disabled")
	ErrSessionInvalid     = errors.New("session is invalid or expired")
	ErrSessionIdle        = fmt.Errorf("%w: signed out after a period without activity; sign in again", ErrSessionInvalid)
)

const (
	persistentLockoutThreshold = 5
	persistentLockoutDuration  = 15 * time.Minute

	// addressLimit is how many failed sign-ins one address may have in 15 minutes. A whole office can share an address,
	// and each account has a lock of its own, so this only has to stop someone who tries many accounts.
	addressLimit = 60
)

// Service manages local and OIDC user accounts, sessions, and authentication auditing.
type Service struct {
	db             *sql.DB
	cfg            *config.Config
	audit          *audit.Logger
	oidc           *OIDCClient
	vaultCipher    *vault.Cipher
	emailLimiter   *LoginRateLimiter
	ipLimiter      *LoginRateLimiter
	onUserDisabled func(ctx context.Context, userID, actorEmail, reason string)
	now            func() time.Time
	signIns        [256]sync.Mutex // each for some of the accounts
}

// NewService constructs the authentication service.
func NewService(st *store.Store, cfg *config.Config, auditLog *audit.Logger) *Service {
	svc := &Service{
		db:           st.DB(),
		cfg:          cfg,
		audit:        auditLog,
		emailLimiter: NewLoginRateLimiter(5, 15*time.Minute),
		ipLimiter:    NewLoginRateLimiter(addressLimit, 15*time.Minute),
		now:          store.NowUTC,
	}
	if cfg != nil && len(cfg.VaultKey) == 32 {
		if c, err := vault.NewCipher(cfg.VaultKey); err == nil {
			svc.vaultCipher = c
		}
	}
	if cfg.AuthMode == config.AuthModeOIDC || cfg.AuthMode == config.AuthModeHybrid {
		svc.oidc = NewOIDCClient(cfg.OIDC, cfg.CookieSecure, nil)
	}
	return svc
}

// SetRateLimiters overrides the default brute-force limiters (useful in tests).
func (s *Service) SetRateLimiters(emailLimiter, ipLimiter *LoginRateLimiter) {
	s.emailLimiter = emailLimiter
	s.ipLimiter = ipLimiter
}

// SetOnUserDisabled registers a callback fired when an admin disables an account,
// enabling immediate revocation of active JIT grants and live SSH/RDP sessions.
func (s *Service) SetOnUserDisabled(fn func(ctx context.Context, userID, actorEmail, reason string)) {
	s.onUserDisabled = fn
}

// CheckLoginRateLimit checks per-IP and per-email brute-force windows before password verification.
func (s *Service) CheckLoginRateLimit(ctx context.Context, email, clientIP string) (bool, time.Duration) {
	emailKey := strings.ToLower(strings.TrimSpace(email))
	if ok, retry := s.ipLimiter.Allow(clientIP); !ok {
		s.recordRateLimited(ctx, emailKey, clientIP, "ip")
		return false, retry
	}
	if ok, retry := s.emailLimiter.Allow(emailKey); !ok {
		s.recordRateLimited(ctx, emailKey, clientIP, "account")
		return false, retry
	}
	return true, 0
}

func (s *Service) recordRateLimited(ctx context.Context, email, clientIP, scope string) {
	if s.audit == nil {
		return
	}
	source, kind, name := "address "+NetworkKey(clientIP), "accounts", email
	if scope == "account" {
		source, kind, name = "account "+email, "addresses", clientIP
	}
	s.audit.RecordOften(ctx, source, kind, name, audit.Entry{
		Action:     "auth.rate_limited",
		Outcome:    "refused",
		Severity:   "medium",
		ActorEmail: email,
		ClientIP:   clientIP,
		Details:    map[string]any{"scope": scope},
	})
}

// SetOIDCClient overrides the OIDC client (useful for custom HTTP transports in tests).
func (s *Service) SetOIDCClient(c *OIDCClient) {
	s.oidc = c
}

// OIDCClient returns the configured OIDC client, or nil if OIDC is disabled.
func (s *Service) OIDCClient() *OIDCClient {
	return s.oidc
}

// SeedDemoUsers ensures the four demo personas exist when demo mode is enabled.
func (s *Service) SeedDemoUsers(ctx context.Context) error {
	if !s.cfg.DemoMode || s.cfg.AuthMode == config.AuthModeOIDC {
		return nil
	}
	pwHash, err := HashPassword(DemoPassword)
	if err != nil {
		return fmt.Errorf("hash demo password: %w", err)
	}
	now := store.FormatTime(store.NowUTC())
	for _, p := range BuiltinDemoPersonas {
		var existingID string
		err := s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, p.Email).Scan(&existingID)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check demo user %s: %w", p.Email, err)
		}
		_, err = s.db.ExecContext(ctx, `
			INSERT INTO users (
				id, email, display_name, role, auth_provider,
				external_subject, tenant_id, password_hash, enabled, created_at, updated_at
			) VALUES (?, ?, ?, ?, 'local', '', '', ?, 1, ?, ?)`,
			uuid.NewString(), p.Email, p.DisplayName, string(p.Role), pwHash, now, now,
		)
		if err != nil {
			return fmt.Errorf("seed demo user %s: %w", p.Email, err)
		}
	}
	return nil
}

// CreateLocalUser creates a local account with an Argon2id hashed password.
func (s *Service) CreateLocalUser(ctx context.Context, email, displayName string, role Role, password string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	displayName = strings.TrimSpace(displayName)
	if email == "" || displayName == "" {
		return nil, errors.New("email and display_name are required")
	}
	if !isValidAccountEmail(email) {
		return nil, errors.New("email must be a valid address up to 254 characters without spaces or control characters")
	}
	if utf8.RuneCountInString(displayName) > 128 || hasAuthControlChar(displayName) {
		return nil, errors.New("display_name must be at most 128 characters without control characters")
	}
	if !isValidRole(role) {
		return nil, fmt.Errorf("invalid role %q", role)
	}
	if err := ValidateNewPassword(password, email); err != nil {
		return nil, err
	}
	pwHash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	now := store.FormatTime(store.NowUTC())
	u := &User{
		ID:           uuid.NewString(),
		Email:        email,
		DisplayName:  displayName,
		Role:         role,
		AuthProvider: "local",
		Enabled:      true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO users (
			id, email, display_name, role, auth_provider,
			external_subject, tenant_id, password_hash, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, 'local', '', '', ?, 1, ?, ?)`,
		u.ID, u.Email, u.DisplayName, string(u.Role), pwHash, now, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("email %q already exists", email)
		}
		return nil, fmt.Errorf("insert local user: %w", err)
	}
	return u, nil
}

// oneSignInAtATime makes the checks for one account wait for each other. Otherwise many guesses that are sent at the
// same moment are all checked before the first of them counts towards the lock.
func (s *Service) oneSignInAtATime(email string) (done func()) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(email))
	lock := &s.signIns[h.Sum32()%uint32(len(s.signIns))]
	lock.Lock()
	return lock.Unlock
}

// RateLimitedError refuses a password or a code without checking it, because too many were wrong.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return "too many wrong passwords or codes, so wait a few minutes and try again"
}

// checkPassword checks a password as soon as there is room for it. The limits count again at that moment, because many
// guesses can be sent before the first of them has failed.
func (s *Service) checkPassword(ctx context.Context, email, clientIP, password, hash string) (ok bool, err error) {
	done, err := waitToHash(ctx)
	if err != nil {
		return false, err
	}
	defer done()
	if allowed, retry := s.CheckLoginRateLimit(ctx, email, clientIP); !allowed {
		return false, &RateLimitedError{retry}
	}
	if ok = verifyPassword(password, hash); !ok {
		s.recordFailure(email, clientIP)
	}
	return ok, nil
}

func (s *Service) recordFailure(email, clientIP string) {
	s.emailLimiter.RecordFailure(strings.ToLower(strings.TrimSpace(email)))
	s.ipLimiter.RecordFailure(strings.TrimSpace(clientIP))
}

// ErrRoleFromIdentityProvider refuses a change of role that the next sign-in would undo.
var ErrRoleFromIdentityProvider = errors.New("the identity provider sets the role of this account, so change the person's group there, or turn the account off here")

// AuthenticateLocal verifies email/password credentials (without a TOTP code) and creates a session token.
func (s *Service) AuthenticateLocal(ctx context.Context, email, password, clientIP, userAgent string) (*User, string, time.Time, error) {
	return s.AuthenticateLocalWithTOTP(ctx, email, password, "", clientIP, userAgent)
}

// AuthenticateLocalWithTOTP verifies email/password plus optional RFC 6238 TOTP code if MFA is enrolled.
func (s *Service) AuthenticateLocalWithTOTP(ctx context.Context, email, password, totpCode, clientIP, userAgent string) (*User, string, time.Time, error) {
	if s.cfg.AuthMode == config.AuthModeOIDC {
		return nil, "", time.Time{}, ErrAuthModeDisabled
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || password == "" {
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	defer s.oneSignInAtATime(email)()

	u, pwHash, err := s.findUserByEmail(ctx, email)
	if err == nil && u.AuthProvider == "local" && u.Locked {
		if s.audit != nil {
			s.audit.RecordOften(ctx, email, "addresses", clientIP, audit.Entry{
				Action:     "auth.account_locked_refused",
				Outcome:    "refused",
				Severity:   "high",
				ActorID:    u.ID,
				ActorEmail: u.Email,
				ActorRole:  string(u.Role),
				ClientIP:   clientIP,
				Details: map[string]any{
					"locked_until":       u.LockedUntil,
					"failed_login_count": u.FailedLoginCount,
				},
			})
		}
		return nil, "", time.Time{}, ErrAccountLocked
	}
	if err != nil || u.AuthProvider != "local" {
		// Run a constant-cost dummy Argon2id check so non-existent or federated emails do not leak timing.
		if ok, err := s.checkPassword(ctx, email, clientIP, password, dummyArgon2Hash); err != nil {
			return nil, "", time.Time{}, err
		} else if ok {
			s.recordFailure(email, clientIP)
		}
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "auth.login_failed",
				Outcome:    "denied",
				Severity:   "medium",
				ActorEmail: email,
				ClientIP:   clientIP,
				Details:    map[string]any{"method": "local_password"},
			})
		}
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if ok, err := s.checkPassword(ctx, email, clientIP, password, pwHash); err != nil {
		return nil, "", time.Time{}, err
	} else if !ok {
		s.recordPersistentLoginFailure(ctx, u, clientIP)
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "auth.login_failed",
				Outcome:    "denied",
				Severity:   "medium",
				ActorEmail: email,
				ClientIP:   clientIP,
				Details:    map[string]any{"method": "local_password"},
			})
		}
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if err := s.checkAccountUsable(ctx, u, clientIP); err != nil {
		return nil, "", time.Time{}, err
	}

	authMethod := "local_password"
	if u.TOTPEnabled {
		if strings.TrimSpace(totpCode) == "" {
			return nil, "", time.Time{}, ErrMFARequired
		}
		step, vErr := s.verifyUserTOTPCode(ctx, u.ID, totpCode, true)
		if vErr != nil {
			s.emailLimiter.RecordFailure(email)
			s.ipLimiter.RecordFailure(clientIP)
			s.recordPersistentLoginFailure(ctx, u, clientIP)
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "auth.mfa_failed",
					Outcome:    "denied",
					Severity:   "medium",
					ActorID:    u.ID,
					ActorEmail: u.Email,
					ActorRole:  string(u.Role),
					ClientIP:   clientIP,
					Details:    map[string]any{"mfa_method": "totp_rfc6238"},
				})
			}
			return nil, "", time.Time{}, ErrInvalidMFACode
		}
		// Atomically claim this TOTP time step (CAS) so two concurrent logins cannot replay the same 6-digit code.
		res, uErr := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, u.ID, step)
		if uErr != nil {
			return nil, "", time.Time{}, fmt.Errorf("record totp step: %w", uErr)
		}
		if affected, raErr := res.RowsAffected(); raErr == nil && affected == 0 {
			s.emailLimiter.RecordFailure(email)
			s.ipLimiter.RecordFailure(clientIP)
			s.recordPersistentLoginFailure(ctx, u, clientIP)
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "auth.mfa_failed",
					Outcome:    "denied",
					Severity:   "medium",
					ActorID:    u.ID,
					ActorEmail: u.Email,
					ActorRole:  string(u.Role),
					ClientIP:   clientIP,
					Reason:     "Concurrent TOTP code replay rejected",
					Details:    map[string]any{"mfa_method": "totp_rfc6238", "replay": true},
				})
			}
			return nil, "", time.Time{}, ErrInvalidMFACode
		}
		authMethod = "local_password_totp"
	}

	s.emailLimiter.Reset(email)
	s.clearPersistentLoginFailures(ctx, u)
	token, exp, err := s.issueSession(ctx, u, authMethod, clientIP, userAgent)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return u, token, exp, nil
}

// AuthenticateDemoPersona signs in as one of the seeded demo personas when DemoMode is active.
func (s *Service) AuthenticateDemoPersona(ctx context.Context, email, clientIP, userAgent string) (*User, string, time.Time, error) {
	if !s.cfg.DemoMode || s.cfg.AuthMode == config.AuthModeOIDC {
		return nil, "", time.Time{}, ErrAuthModeDisabled
	}
	email = strings.ToLower(strings.TrimSpace(email))
	isDemo := false
	for _, p := range BuiltinDemoPersonas {
		if p.Email == email {
			isDemo = true
			break
		}
	}
	if !isDemo {
		return nil, "", time.Time{}, ErrInvalidCredentials
	}

	u, _, err := s.findUserByEmail(ctx, email)
	if err != nil {
		return nil, "", time.Time{}, ErrInvalidCredentials
	}
	if err := s.checkAccountUsable(ctx, u, clientIP); err != nil {
		return nil, "", time.Time{}, err
	}
	if u.Locked {
		return nil, "", time.Time{}, ErrAccountLocked
	}

	token, exp, err := s.issueSession(ctx, u, "demo_persona", clientIP, userAgent)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return u, token, exp, nil
}

// UpsertOIDCUser provisions or updates a user authenticated via Entra ID / OIDC
// and issues a Sliprail browser session token.
func (s *Service) UpsertOIDCUser(ctx context.Context, id OIDCIdentity, clientIP, userAgent string) (*User, string, time.Time, error) {
	email := strings.ToLower(strings.TrimSpace(id.Email))
	if email == "" {
		return nil, "", time.Time{}, errors.New("OIDC identity missing email/preferred_username claim")
	}
	if !isValidAccountEmail(email) {
		return nil, "", time.Time{}, errors.New("OIDC identity email claim is invalid")
	}
	subject := strings.TrimSpace(id.Subject)
	if subject == "" {
		return nil, "", time.Time{}, errors.New("OIDC identity missing subject claim")
	}
	if utf8.RuneCountInString(subject) > 256 || hasAuthControlChar(subject) {
		return nil, "", time.Time{}, errors.New("OIDC identity subject claim is invalid")
	}
	if !isValidRole(id.Role) {
		return nil, "", time.Time{}, fmt.Errorf("invalid role %q", id.Role)
	}
	tenantID := strings.TrimSpace(id.TenantID)
	if utf8.RuneCountInString(tenantID) > 128 || hasAuthControlChar(tenantID) {
		return nil, "", time.Time{}, errors.New("OIDC identity tenant claim is invalid")
	}
	displayName := stripAuthControlChars(strings.TrimSpace(id.DisplayName))
	if displayName == "" {
		displayName = email
	}
	displayName = truncateString(displayName, 128)
	now := store.FormatTime(store.NowUTC())
	groups := tidyGroups(id.Groups, id.Roles)
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return nil, "", time.Time{}, err
	}

	// 1. Prefer immutable (external_subject, tenant_id) binding so legitimate Entra ID email/UPN
	//    renames update the existing account cleanly without breaking identity continuity.
	u, err := s.findUserByExternalSubject(ctx, subject, tenantID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", time.Time{}, err
	}
	var before *User // state before this sign-in; stays nil for a new account
	if u != nil {
		if err := s.checkAccountUsable(ctx, u, clientIP); err != nil {
			return nil, "", time.Time{}, err
		}
		prev := *u
		before = &prev
		u.Email = email
		u.DisplayName = displayName
		u.Role = id.Role
		u.AuthProvider = "oidc"
		u.TenantID = tenantID
		u.Groups = groups
		u.UpdatedAt = now
		_, err = s.db.ExecContext(ctx, `
			UPDATE users
			SET email = ?, display_name = ?, role = ?, auth_provider = 'oidc', tenant_id = ?, idp_groups = ?, updated_at = ?
			WHERE id = ?`,
			u.Email, u.DisplayName, string(u.Role), u.TenantID, string(groupsJSON), now, u.ID,
		)
		if err != nil {
			return nil, "", time.Time{}, fmt.Errorf("update OIDC user by subject: %w", err)
		}
	} else {
		// 2. Fallback to email lookup, strictly refusing to overwrite an account already bound
		//    to a different external_subject or tenant_id (prevents OIDC account-linking hijacks).
		existing, _, emailErr := s.findUserByEmail(ctx, email)
		if emailErr != nil && !errors.Is(emailErr, sql.ErrNoRows) {
			return nil, "", time.Time{}, emailErr
		}
		if existing == nil {
			u = &User{
				ID:              uuid.NewString(),
				Email:           email,
				DisplayName:     displayName,
				Role:            id.Role,
				AuthProvider:    "oidc",
				ExternalSubject: subject,
				TenantID:        tenantID,
				Groups:          groups,
				Enabled:         true,
				CreatedAt:       now,
				UpdatedAt:       now,
			}
			_, err = s.db.ExecContext(ctx, `
				INSERT INTO users (
					id, email, display_name, role, auth_provider,
					external_subject, tenant_id, idp_groups, password_hash, enabled, created_at, updated_at
				) VALUES (?, ?, ?, ?, 'oidc', ?, ?, ?, '', 1, ?, ?)`,
				u.ID, u.Email, u.DisplayName, string(u.Role), u.ExternalSubject, u.TenantID, string(groupsJSON), now, now,
			)
			if err != nil {
				return nil, "", time.Time{}, fmt.Errorf("create OIDC user: %w", err)
			}
		} else {
			if err := s.checkAccountUsable(ctx, existing, clientIP); err != nil {
				return nil, "", time.Time{}, err
			}
			subjectConflict := existing.ExternalSubject != "" && existing.ExternalSubject != subject
			tenantConflict := existing.TenantID != "" && tenantID != "" && !strings.EqualFold(existing.TenantID, tenantID)
			if subjectConflict || tenantConflict {
				if s.audit != nil {
					_, _ = s.audit.Record(ctx, audit.Entry{
						Action:     "auth.oidc_subject_mismatch",
						Outcome:    "denied",
						Severity:   "high",
						ActorID:    existing.ID,
						ActorEmail: existing.Email,
						ActorRole:  string(existing.Role),
						ClientIP:   clientIP,
						Reason:     "Refused OIDC sign-in whose subject or tenant conflicts with existing bound account",
						Details: map[string]any{
							"existing_subject":  existing.ExternalSubject,
							"presented_subject": subject,
							"existing_tenant":   existing.TenantID,
							"presented_tenant":  tenantID,
						},
					})
				}
				return nil, "", time.Time{}, ErrOIDCSubjectMismatch
			}
			prev := *existing
			before = &prev
			u = existing
			u.DisplayName = displayName
			u.Role = id.Role
			u.AuthProvider = "oidc"
			u.ExternalSubject = subject
			u.TenantID = tenantID
			u.Groups = groups
			u.UpdatedAt = now
			_, err = s.db.ExecContext(ctx, `
				UPDATE users
				SET display_name = ?, role = ?, auth_provider = 'oidc', external_subject = ?, tenant_id = ?, idp_groups = ?, updated_at = ?
				WHERE id = ?`,
				u.DisplayName, string(u.Role), u.ExternalSubject, u.TenantID, string(groupsJSON), now, u.ID,
			)
			if err != nil {
				return nil, "", time.Time{}, fmt.Errorf("update OIDC user: %w", err)
			}
		}
	}

	s.recordOIDCAccountChange(ctx, before, u, clientIP, id.GroupsLeftOut)

	token, exp, err := s.issueSession(ctx, u, "oidc", clientIP, userAgent)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return u, token, exp, nil
}

// recordOIDCAccountChange logs accounts created, linked, or given a different address, role, or other groups by an identity
// provider sign-in. Without it, a group change that grants administrator access would leave no trace.
func (s *Service) recordOIDCAccountChange(ctx context.Context, before, after *User, clientIP string, groupsLeftOut bool) {
	if s.audit == nil {
		return
	}
	entry := audit.Entry{
		Action:     "user.created",
		Outcome:    "success",
		Severity:   "medium",
		ActorID:    after.ID,
		ActorEmail: after.Email,
		ActorRole:  string(after.Role),
		ClientIP:   clientIP,
		Reason:     "Account created at first identity provider sign-in",
		Details: map[string]any{
			"new_user_email": after.Email,
			"new_user_role":  string(after.Role),
			"auth_provider":  after.AuthProvider,
			"groups":         after.Groups,
		},
	}
	if before != nil {
		added, removed := newIn(after.Groups, before.Groups), newIn(before.Groups, after.Groups)
		if before.Role == after.Role && before.AuthProvider == after.AuthProvider && before.Email == after.Email && len(added)+len(removed) == 0 {
			return
		}
		entry.Action = "user.updated"
		entry.Reason = "Account updated from identity provider claims at sign-in"
		if rolePrivilegeRank(after.Role) > rolePrivilegeRank(before.Role) {
			entry.Severity = "high"
		}
		entry.Details = map[string]any{
			"target_user_id":         after.ID,
			"target_user_email":      after.Email,
			"previous_user_email":    before.Email,
			"previous_role":          string(before.Role),
			"new_role":               string(after.Role),
			"previous_auth_provider": before.AuthProvider,
			"auth_provider":          after.AuthProvider,
			"enabled":                after.Enabled,
			"groups_added":           added,
			"groups_removed":         removed,
		}
	}
	if groupsLeftOut {
		entry.Details["groups_left_out"] = true // too many for the token, so Sliprail does not know them
	}
	_, _ = s.audit.Record(ctx, entry)
}

const maxGroups = 500

// tidyGroups returns the groups and app roles of a person without repeats, in a fixed order.
func tidyGroups(lists ...[]string) []string {
	out := []string{}
	for _, raw := range slices.Concat(lists...) {
		name := strings.Join(strings.Fields(raw), " ")
		if name == "" || utf8.RuneCountInString(name) > 254 || hasAuthControlChar(name) || slices.ContainsFunc(out, func(g string) bool { return strings.EqualFold(g, name) }) {
			continue
		}
		if out = append(out, name); len(out) == maxGroups {
			break
		}
	}
	slices.Sort(out)
	return out
}

// newIn returns the entries of a list that another one does not have.
func newIn(list, other []string) []string {
	out := []string{}
	for _, g := range list {
		if !slices.Contains(other, g) {
			out = append(out, g)
		}
	}
	return out
}

// AuthenticateSession validates an opaque session token from a cookie and returns its User.
func (s *Service) AuthenticateSession(ctx context.Context, rawToken string) (*User, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, ErrSessionInvalid
	}
	tokenHash := hashToken(rawToken)

	var userID, expiresAt, lastActiveAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, expires_at, last_active_at FROM auth_sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(&userID, &expiresAt, &lastActiveAt)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	if cutoff := s.idleCutoff(); lastActiveAt <= cutoff {
		s.endIdleSession(ctx, tokenHash, userID, lastActiveAt)
		return nil, ErrSessionIdle
	}

	exp, err := store.ParseTime(expiresAt)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE token_hash = ?`, tokenHash)
		return nil, ErrSessionInvalid
	}

	u, err := s.GetUserByID(ctx, userID)
	if err != nil || !u.Enabled {
		return nil, ErrSessionInvalid
	}
	return u, nil
}

// BackgroundRequestHeader marks requests the console sends on its own, such as its regular refresh.
// They authenticate as usual but do not count as user activity.
const BackgroundRequestHeader = "X-Sliprail-Background"

// activityWriteInterval limits how often a busy session writes its last activity time.
const activityWriteInterval = 10 * time.Second

// IsSignedIn reports whether a sign-in still exists, without counting as activity. It can be used for something that
// stays open, such as watching a session.
func (s *Service) IsSignedIn(ctx context.Context, rawToken string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_sessions WHERE token_hash = ? AND expires_at > ?`, hashToken(rawToken), store.FormatTime(store.NowUTC())).Scan(&n)
	return err == nil && n > 0
}

// idleCutoff returns the activity time at or before which a session has been idle too long.
// It is empty, and so matches no session, when the idle timeout is off.
func (s *Service) idleCutoff() string {
	if s.cfg.ConsoleIdleTimeout <= 0 {
		return ""
	}
	return store.FormatTime(s.now().Add(-s.cfg.ConsoleIdleTimeout))
}

// RecordActivity restarts the idle timeout for a signed-in session.
func (s *Service) RecordActivity(ctx context.Context, rawToken string) {
	if s.cfg.ConsoleIdleTimeout <= 0 {
		return
	}
	now := s.now()
	_, _ = s.db.ExecContext(ctx,
		`UPDATE auth_sessions SET last_active_at = ? WHERE token_hash = ? AND last_active_at < ?`,
		store.FormatTime(now), hashToken(rawToken), store.FormatTime(now.Add(-activityWriteInterval)))
}

func (s *Service) endIdleSession(ctx context.Context, tokenHash, userID, lastActiveAt string) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE token_hash = ? AND last_active_at = ?`, tokenHash, lastActiveAt)
	if err != nil || s.audit == nil {
		return
	}
	// Several requests can arrive at once with the same idle session. Log it once.
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return
	}
	u, err := s.GetUserByID(ctx, userID)
	if err != nil {
		return
	}
	_, _ = s.audit.Record(ctx, audit.Entry{
		Action:     "auth.idle_signed_out",
		Outcome:    "success",
		Severity:   "info",
		ActorID:    u.ID,
		ActorEmail: u.Email,
		ActorRole:  string(u.Role),
		Reason:     fmt.Sprintf("No activity for %s", s.cfg.ConsoleIdleTimeout),
		Details:    map[string]any{"last_active_at": lastActiveAt},
	})
}

// Logout invalidates the current session token and writes an audit event. Set idle when the
// console signed the user out because of inactivity.
func (s *Service) Logout(ctx context.Context, rawToken string, user *User, clientIP string, idle bool) error {
	if rawToken != "" {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE token_hash = ?`, hashToken(rawToken))
	}
	if s.audit != nil && user != nil {
		action, reason := "auth.logout", ""
		if idle {
			action, reason = "auth.idle_signed_out", fmt.Sprintf("No activity for %s", s.cfg.ConsoleIdleTimeout)
		}
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     action,
			Reason:     reason,
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   clientIP,
		})
	}
	return nil
}

// GetUserByID loads a user by primary key.
func (s *Service) GetUserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// userColumns lists the users columns read by scanUser, in scan order.
const userColumns = `id, email, display_name, role, auth_provider, external_subject,
	tenant_id, enabled, totp_enabled, failed_login_count, locked_until, created_at, updated_at, last_login_at,
	access_validated_at, access_validated_by, access_validation_note, disabled_reason, idp_groups`

// scanUser reads a row selected with userColumns. Extra destinations are scanned after those columns.
func scanUser(row interface{ Scan(...any) error }, extra ...any) (*User, error) {
	var u User
	var enabled, totpEnabled int
	var groups string
	dest := []any{
		&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.AuthProvider, &u.ExternalSubject,
		&u.TenantID, &enabled, &totpEnabled, &u.FailedLoginCount, &u.LockedUntil, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt,
		&u.AccessValidatedAt, &u.AccessValidatedBy, &u.AccessValidationNote, &u.DisabledReason, &groups,
	}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return nil, err
	}
	u.Enabled = enabled == 1
	u.TOTPEnabled = totpEnabled == 1
	_ = json.Unmarshal([]byte(groups), &u.Groups) // unreadable groups are no groups
	u.Locked = isLockedUntil(u.LockedUntil, store.NowUTC())
	return &u, nil
}

// UpdateUser changes a user's RBAC role and/or enabled state.
// Disabling a user immediately revokes all active browser sessions and triggers PAM offboarding callbacks.
func (s *Service) UpdateUser(ctx context.Context, actor *User, clientIP, targetUserID string, newRole *Role, enabled *bool) (*User, error) {
	if actor == nil || actor.Role != RoleAdmin {
		return nil, errors.New("administrator privileges required")
	}
	target, err := s.GetUserByID(ctx, targetUserID)
	if err != nil {
		return nil, errors.New("user not found")
	}

	role := target.Role
	if newRole != nil {
		if !isValidRole(*newRole) {
			return nil, fmt.Errorf("invalid role %q", *newRole)
		}
		if target.ID == actor.ID && *newRole != RoleAdmin {
			return nil, errors.New("cannot demote your own administrator account")
		}
		if target.AuthProvider == "oidc" && *newRole != target.Role {
			return nil, ErrRoleFromIdentityProvider // the next sign-in would undo it without a word
		}
		role = *newRole
	}

	en := target.Enabled
	if enabled != nil {
		if target.ID == actor.ID && !*enabled {
			return nil, errors.New("cannot disable your own administrator account")
		}
		en = *enabled
	}

	nowStr := store.FormatTime(store.NowUTC())
	wasDisabledNow := target.Enabled && !en
	roleDemoted := rolePrivilegeRank(role) < rolePrivilegeRank(target.Role)

	// Perform role/enabled update, last-admin invariant verification, and session revocation atomically
	// inside a single SQLite write transaction so concurrent admins cannot leave zero enabled admins.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin user update tx: %w", err)
	}
	// Write only what was asked for, so a role change cannot undo someone else's simultaneous disable.
	var roleArg, enabledArg any
	if newRole != nil {
		roleArg = string(role)
	}
	if enabled != nil {
		enabledArg = boolInt(en)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET role = COALESCE(?, role), enabled = COALESCE(?, enabled), updated_at = ? WHERE id = ?`,
		roleArg, enabledArg, nowStr, target.ID,
	); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("update user: %w", err)
	}
	if enabled != nil && !en {
		// Also applies to an account the access policy already suspended, so that a later
		// revalidation cannot bring back someone an administrator has offboarded.
		if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled_reason = ? WHERE id = ?`,
			DisabledByAdministrator, target.ID); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("record disabled reason: %w", err)
		}
	}
	if !target.Enabled && en {
		// Re-enabling confirms the access is still needed, so both access clocks restart.
		if err := markAccessValidated(ctx, tx, target.ID, actor.Email, "Account re-enabled by administrator", nowStr); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	if target.Role == RoleAdmin && target.Enabled && (role != RoleAdmin || !en) {
		var remainingAdmins int
		if qErr := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1`,
		).Scan(&remainingAdmins); qErr != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("verify remaining administrators: %w", qErr)
		}
		if remainingAdmins == 0 {
			_ = tx.Rollback()
			return nil, errors.New("cannot demote or disable the last enabled administrator account")
		}
	}
	if wasDisabledNow || roleDemoted {
		// Force immediate re-authentication whenever an account is disabled or privilege tier is reduced.
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, target.ID); err != nil {
			_ = tx.Rollback()
			return nil, fmt.Errorf("revoke user auth sessions: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit user update: %w", err)
	}

	if wasDisabledNow && s.onUserDisabled != nil {
		s.onUserDisabled(ctx, target.ID, actor.Email, "Account disabled by administrator")
	}

	action := "user.updated"
	sev := "medium"
	if wasDisabledNow || (enabled != nil && !en && target.DisabledReason != DisabledByAdministrator) {
		action = "user.disabled"
		sev = "high"
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     action,
			Outcome:    "success",
			Severity:   sev,
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"target_user_id":    target.ID,
				"target_user_email": target.Email,
				"previous_role":     string(target.Role),
				"new_role":          string(role),
				"enabled":           en,
			},
		})
	}
	return s.GetUserByID(ctx, target.ID)
}

// RevokeUserSessions deletes all active browser auth sessions for targetUserID.
func (s *Service) RevokeUserSessions(ctx context.Context, actor *User, clientIP, targetUserID string) (int64, error) {
	if actor == nil || actor.Role != RoleAdmin {
		return 0, errors.New("administrator privileges required")
	}
	target, err := s.GetUserByID(ctx, targetUserID)
	if err != nil {
		return 0, errors.New("user not found")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, target.ID)
	if err != nil {
		return 0, fmt.Errorf("revoke auth sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "user.sessions_revoked",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"target_user_id":    target.ID,
				"target_user_email": target.Email,
				"sessions_revoked":  n,
			},
		})
	}
	return n, nil
}

// ResetLocalPassword sets a fresh Argon2id password for a local user account, revokes all active
// browser auth sessions for that user, clears brute-force rate limits, and records a high-severity audit event.
func (s *Service) ResetLocalPassword(ctx context.Context, actor *User, clientIP, targetUserID, newPassword string) (int64, error) {
	if actor == nil || actor.Role != RoleAdmin {
		return 0, errors.New("administrator privileges required")
	}
	target, err := s.GetUserByID(ctx, targetUserID)
	if err != nil {
		return 0, errors.New("user not found")
	}
	if err := ValidateNewPassword(newPassword, target.Email); err != nil {
		return 0, err
	}
	if target.AuthProvider != "local" {
		return 0, errors.New("password reset applies only to local accounts (manage federated accounts in Entra ID / OIDC)")
	}

	pwHash, err := HashPassword(newPassword)
	if err != nil {
		return 0, fmt.Errorf("hash password: %w", err)
	}
	now := store.FormatTime(store.NowUTC())

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin password reset tx: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, failed_login_count = 0, locked_until = '', updated_at = ? WHERE id = ?`, pwHash, now, target.ID); err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("update password hash: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, target.ID)
	if err != nil {
		_ = tx.Rollback()
		return 0, fmt.Errorf("revoke sessions after password reset: %w", err)
	}
	revoked, _ := res.RowsAffected()
	tokens, err := revokeAPITokens(ctx, tx, target.ID, now)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit password reset: %w", err)
	}

	if s.emailLimiter != nil {
		s.emailLimiter.Reset(strings.ToLower(strings.TrimSpace(target.Email)))
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "user.password_reset",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"target_user_id":    target.ID,
				"target_user_email": target.Email,
				"sessions_revoked":  revoked,
				"tokens_revoked":    tokens,
			},
		})
	}
	return revoked, nil
}

// UnlockUser clears persistent failed-login lockouts and in-memory email rate-limiting for a user account.
func (s *Service) UnlockUser(ctx context.Context, actor *User, clientIP, targetUserID string) (*User, error) {
	if actor == nil || actor.Role != RoleAdmin {
		return nil, errors.New("administrator privileges required")
	}
	target, err := s.GetUserByID(ctx, targetUserID)
	if err != nil {
		return nil, errors.New("user not found")
	}
	now := store.FormatTime(store.NowUTC())
	if _, err := s.db.ExecContext(ctx, `
		UPDATE users SET failed_login_count = 0, locked_until = '', updated_at = ? WHERE id = ?`,
		now, target.ID,
	); err != nil {
		return nil, fmt.Errorf("unlock user: %w", err)
	}
	if s.emailLimiter != nil {
		s.emailLimiter.Reset(strings.ToLower(strings.TrimSpace(target.Email)))
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "user.unlocked",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"target_user_id":    target.ID,
				"target_user_email": target.Email,
				"prev_failed_count": target.FailedLoginCount,
				"prev_locked_until": target.LockedUntil,
			},
		})
	}
	return s.GetUserByID(ctx, target.ID)
}

func (s *Service) recordPersistentLoginFailure(ctx context.Context, u *User, clientIP string) {
	now := store.NowUTC()
	nowStr := store.FormatTime(now)
	var nextCount int
	if err := s.db.QueryRowContext(ctx, `
		UPDATE users
		SET failed_login_count = failed_login_count + 1, updated_at = ?
		WHERE id = ?
		RETURNING failed_login_count`,
		nowStr, u.ID,
	).Scan(&nextCount); err != nil {
		return
	}
	lockedUntil := ""
	if nextCount >= persistentLockoutThreshold {
		lockedUntil = store.FormatTime(now.Add(persistentLockoutDuration))
		_, _ = s.db.ExecContext(ctx, `
			UPDATE users SET locked_until = ?, updated_at = ? WHERE id = ?`,
			lockedUntil, nowStr, u.ID,
		)
	}
	u.FailedLoginCount = nextCount
	u.LockedUntil = lockedUntil
	u.Locked = lockedUntil != ""
	if lockedUntil != "" && s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "auth.account_locked",
			Outcome:    "refused",
			Severity:   "high",
			ActorID:    u.ID,
			ActorEmail: u.Email,
			ActorRole:  string(u.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"failed_login_count": nextCount,
				"locked_until":       lockedUntil,
				"lockout_minutes":    int(persistentLockoutDuration.Minutes()),
			},
		})
	}
}

func (s *Service) clearPersistentLoginFailures(ctx context.Context, u *User) {
	if u.FailedLoginCount == 0 && u.LockedUntil == "" {
		return
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE users SET failed_login_count = 0, locked_until = '' WHERE id = ?`, u.ID)
	u.FailedLoginCount = 0
	u.LockedUntil = ""
	u.Locked = false
}

func isLockedUntil(lockedUntil string, now time.Time) bool {
	if strings.TrimSpace(lockedUntil) == "" {
		return false
	}
	t, err := store.ParseTime(lockedUntil)
	if err != nil {
		return false
	}
	return now.Before(t)
}

// ListUsers returns all users ordered by email.
func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY email ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	now := store.NowUTC()
	out := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	nowStr := store.FormatTime(now)
	counts := make(map[string]int)
	sRows, sErr := s.db.QueryContext(ctx, `SELECT user_id, COUNT(*) FROM auth_sessions WHERE expires_at > ? AND last_active_at > ? GROUP BY user_id`, nowStr, s.idleCutoff())
	if sErr != nil {
		return nil, fmt.Errorf("count active auth sessions: %w", sErr)
	}
	for sRows.Next() {
		var uid string
		var cnt int
		if scanErr := sRows.Scan(&uid, &cnt); scanErr != nil {
			sRows.Close()
			return nil, fmt.Errorf("scan active auth session count: %w", scanErr)
		}
		counts[uid] = cnt
	}
	sRowsErr := sRows.Err()
	sRows.Close()
	if sRowsErr != nil {
		return nil, fmt.Errorf("iterate active auth session counts: %w", sRowsErr)
	}
	for i := range out {
		out[i].ActiveAuthSessions = counts[out[i].ID]
	}
	return out, nil
}

func (s *Service) findUserByExternalSubject(ctx context.Context, subject, tenantID string) (*User, error) {
	if subject == "" {
		return nil, sql.ErrNoRows
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE external_subject = ? AND tenant_id = ?`, subject, tenantID))
}

func (s *Service) findUserByEmail(ctx context.Context, email string) (*User, string, error) {
	var pwHash string
	u, err := scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+`, password_hash FROM users WHERE email = ?`, email), &pwHash)
	if err != nil {
		return nil, "", err
	}
	return u, pwHash, nil
}

func (s *Service) issueSession(ctx context.Context, u *User, method, clientIP, userAgent string) (string, time.Time, error) {
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", time.Time{}, fmt.Errorf("generate session token: %w", err)
	}
	defer vault.ZeroBytes(rawBytes)
	rawToken := base64.RawURLEncoding.EncodeToString(rawBytes)
	tokenHash := hashToken(rawToken)

	now := s.now()
	exp := now.Add(s.cfg.SessionTTL)
	nowStr := store.FormatTime(now)
	expStr := store.FormatTime(exp)

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO auth_sessions (token_hash, user_id, auth_method, client_ip, user_agent, created_at, expires_at, last_active_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tokenHash, u.ID, method, clientIP, truncateString(userAgent, 256), nowStr, expStr, nowStr,
	)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store auth session: %w", err)
	}

	_, _ = s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, nowStr, u.ID)
	u.LastLoginAt = nowStr

	action := "auth.login"
	if method == "oidc" {
		action = "auth.oidc_callback"
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     action,
			Outcome:    "success",
			ActorID:    u.ID,
			ActorEmail: u.Email,
			ActorRole:  string(u.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"method":    method,
				"tenant_id": u.TenantID,
			},
		})
	}
	return rawToken, exp, nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func isValidRole(r Role) bool {
	switch r {
	case RoleOperator, RoleApprover, RoleAuditor, RoleAdmin:
		return true
	default:
		return false
	}
}

func rolePrivilegeRank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleApprover:
		return 2
	case RoleAuditor:
		return 1
	default:
		return 0
	}
}

func truncateString(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func hasAuthControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func stripAuthControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isValidAccountEmail(email string) bool {
	if email == "" || utf8.RuneCountInString(email) > 254 || hasAuthControlChar(email) {
		return false
	}
	if strings.ContainsAny(email, " \t") {
		return false
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 || strings.IndexByte(email[at+1:], '@') >= 0 {
		return false
	}
	return true
}

// HasAdministrator reports whether anybody who can sign in is an administrator.
func (s *Service) HasAdministrator(ctx context.Context) (has bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND enabled = 1)`).Scan(&has)
	return has, err
}
