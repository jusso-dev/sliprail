package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

var (
	// ErrAuthSessionNotFound is returned when a user tries to revoke a session ID that does not belong to them.
	ErrAuthSessionNotFound = errors.New("session not found")
	// ErrInvalidCurrentPassword is returned when self-service password rotation fails current-password verification.
	ErrInvalidCurrentPassword = errors.New("current password is incorrect")
)

// AuthSessionInfo summarises one active browser or CLI authentication session without exposing token hashes.
type AuthSessionInfo struct {
	ID         string `json:"id"`
	AuthMethod string `json:"auth_method"`
	ClientIP   string `json:"client_ip"`
	UserAgent  string `json:"user_agent"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	LastActive string `json:"last_active_at"`
	Current    bool   `json:"current"`
}

func derivePublicSessionID(tokenHash string) string {
	sum := sha256.Sum256([]byte("sliprail-public-session-id:" + tokenHash))
	return "as_" + hex.EncodeToString(sum[:12])
}

// ListOwnSessions returns all active browser and CLI auth sessions belonging to user, pruning expired rows first.
func (s *Service) ListOwnSessions(ctx context.Context, user *User, currentRawToken string) ([]AuthSessionInfo, error) {
	if user == nil {
		return nil, ErrSessionInvalid
	}
	now := store.NowUTC()
	nowStr := store.FormatTime(now)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ? AND (expires_at <= ? OR last_active_at <= ?)`, user.ID, nowStr, s.idleCutoff())

	currentHash := ""
	if strings.TrimSpace(currentRawToken) != "" {
		currentHash = hashToken(currentRawToken)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT token_hash, auth_method, client_ip, user_agent, created_at, expires_at, last_active_at
		FROM auth_sessions
		WHERE user_id = ? AND expires_at > ?
		ORDER BY created_at DESC`,
		user.ID, nowStr,
	)
	if err != nil {
		return nil, fmt.Errorf("list own auth sessions: %w", err)
	}
	defer rows.Close()

	sessions := make([]AuthSessionInfo, 0)
	for rows.Next() {
		var tokenHash, method, ip, ua, createdAt, expiresAt, lastActive string
		if err := rows.Scan(&tokenHash, &method, &ip, &ua, &createdAt, &expiresAt, &lastActive); err != nil {
			return nil, fmt.Errorf("scan own auth session: %w", err)
		}
		if exp, parseErr := store.ParseTime(expiresAt); parseErr == nil && now.After(exp) {
			continue
		}
		sessions = append(sessions, AuthSessionInfo{
			ID:         derivePublicSessionID(tokenHash),
			AuthMethod: method,
			ClientIP:   ip,
			UserAgent:  ua,
			CreatedAt:  createdAt,
			ExpiresAt:  expiresAt,
			LastActive: lastActive,
			Current:    currentHash != "" && tokenHash == currentHash,
		})
	}
	return sessions, rows.Err()
}

// RevokeOwnSession terminates a single auth session strictly belonging to user by its opaque public session ID.
func (s *Service) RevokeOwnSession(ctx context.Context, user *User, clientIP, publicSessionID string) error {
	if user == nil {
		return ErrSessionInvalid
	}
	publicSessionID = strings.TrimSpace(publicSessionID)
	if publicSessionID == "" {
		return ErrAuthSessionNotFound
	}

	rows, err := s.db.QueryContext(ctx, `SELECT token_hash, auth_method, client_ip FROM auth_sessions WHERE user_id = ?`, user.ID)
	if err != nil {
		return fmt.Errorf("query own sessions: %w", err)
	}
	var matchedHash, matchedMethod, matchedIP string
	for rows.Next() {
		var th, method, ip string
		if err := rows.Scan(&th, &method, &ip); err != nil {
			rows.Close()
			return err
		}
		if subtle.ConstantTimeCompare([]byte(derivePublicSessionID(th)), []byte(publicSessionID)) == 1 {
			matchedHash = th
			matchedMethod = method
			matchedIP = ip
			break
		}
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return fmt.Errorf("iterate own sessions: %w", rowsErr)
	}

	if matchedHash == "" {
		return ErrAuthSessionNotFound
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE token_hash = ? AND user_id = ?`, matchedHash, user.ID)
	if err != nil {
		return fmt.Errorf("delete own session: %w", err)
	}
	if affected, raErr := res.RowsAffected(); raErr == nil && affected == 0 {
		return ErrAuthSessionNotFound
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "auth.session_revoked",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"revoked_session_id": publicSessionID,
				"auth_method":        matchedMethod,
				"session_client_ip":  matchedIP,
			},
		})
	}
	return nil
}

// PasswordChange says what a new password has ended, and what still works.
type PasswordChange struct {
	SessionsRevoked int64
	TokensRevoked   int64
	TokensLeft      int64 // made with the old password, and still valid
}

// revokeAPITokens revokes the tokens that an account has made. Whoever had its password can have made them, and they
// would work for up to a year.
func revokeAPITokens(ctx context.Context, tx *sql.Tx, userID, now string) (int64, error) {
	res, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ? WHERE created_by_id = ? AND revoked_at = '' AND expires_at > ?`, now, userID, now)
	if err != nil {
		return 0, fmt.Errorf("revoke api tokens: %w", err)
	}
	return res.RowsAffected()
}

// ChangeOwnPassword verifies the caller's current Argon2id password, sets a new >=10-char password,
// revokes all OTHER active browser/CLI sessions (preserving the caller's current session), and audits the rotation.
func (s *Service) ChangeOwnPassword(ctx context.Context, user *User, clientIP, currentRawToken, currentPassword, newPassword string, revokeTokens bool) (PasswordChange, error) {
	if user == nil {
		return PasswordChange{}, ErrSessionInvalid
	}
	if user.AuthProvider != "local" {
		return PasswordChange{}, errors.New("password rotation applies only to local accounts (manage federated accounts in Entra ID / OIDC)")
	}
	if err := ValidateNewPassword(newPassword, user.Email); err != nil {
		return PasswordChange{}, err
	}

	defer s.oneSignInAtATime(strings.ToLower(strings.TrimSpace(user.Email)))()
	var storedHash string
	if err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, user.ID).Scan(&storedHash); err != nil {
		return PasswordChange{}, fmt.Errorf("load user password hash: %w", err)
	}
	if ok, err := s.checkPassword(ctx, user.Email, clientIP, currentPassword, storedHash); err != nil {
		return PasswordChange{}, err
	} else if !ok {
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "auth.password_change_failed",
				Outcome:    "denied",
				Severity:   "medium",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				ClientIP:   clientIP,
				Reason:     "Invalid current password supplied during self-service password rotation",
			})
		}
		return PasswordChange{}, ErrInvalidCurrentPassword
	}
	if newPassword == currentPassword {
		return PasswordChange{}, errors.New("new password must differ from current password")
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return PasswordChange{}, fmt.Errorf("hash new password: %w", err)
	}
	now := store.FormatTime(store.NowUTC())
	currentHash := ""
	if strings.TrimSpace(currentRawToken) != "" {
		currentHash = hashToken(currentRawToken)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PasswordChange{}, fmt.Errorf("begin change-password tx: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, failed_login_count = 0, locked_until = '', updated_at = ? WHERE id = ?`, newHash, now, user.ID); err != nil {
		_ = tx.Rollback()
		return PasswordChange{}, fmt.Errorf("update user password: %w", err)
	}

	var revoked int64
	if currentHash != "" {
		res, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?`, user.ID, currentHash)
		if err != nil {
			_ = tx.Rollback()
			return PasswordChange{}, fmt.Errorf("revoke other sessions: %w", err)
		}
		revoked, _ = res.RowsAffected()
	} else {
		res, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, user.ID)
		if err != nil {
			_ = tx.Rollback()
			return PasswordChange{}, fmt.Errorf("revoke sessions: %w", err)
		}
		revoked, _ = res.RowsAffected()
	}

	change := PasswordChange{SessionsRevoked: revoked}
	if revokeTokens {
		if change.TokensRevoked, err = revokeAPITokens(ctx, tx, user.ID, now); err != nil {
			_ = tx.Rollback()
			return PasswordChange{}, err
		}
	} else if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE created_by_id = ? AND revoked_at = '' AND expires_at > ?`, user.ID, now).Scan(&change.TokensLeft); err != nil {
		_ = tx.Rollback()
		return PasswordChange{}, fmt.Errorf("count api tokens: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return PasswordChange{}, fmt.Errorf("commit password change: %w", err)
	}

	if s.emailLimiter != nil {
		s.emailLimiter.Reset(strings.ToLower(strings.TrimSpace(user.Email)))
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "auth.password_changed",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"other_sessions_revoked": revoked,
				"tokens_revoked":         change.TokensRevoked,
				"active_api_tokens":      change.TokensLeft,
			},
		})
	}
	return change, nil
}
