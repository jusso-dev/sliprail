package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

const recoveryActor = "system:recover-admin"

// RecoverAdmin restores administrator access when nobody can sign in. It is only reachable from the
// server's command line, where the caller can already read and write the database.
//
// An existing account is enabled and made an administrator. A local account also gets the new password
// and, when resetMFA is set, loses its TOTP enrolment. If no account has that email, a local one is created.
func (s *Service) RecoverAdmin(ctx context.Context, email, password string, resetMFA bool) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !isValidAccountEmail(email) {
		return nil, errors.New("enter a valid email address")
	}
	existing, _, err := s.findUserByEmail(ctx, email)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("find account: %w", err)
	}
	federated := existing != nil && existing.AuthProvider != "local"
	var hash string
	if !federated {
		if err := ValidateNewPassword(password, email); err != nil {
			return nil, err
		}
		if hash, err = HashPassword(password); err != nil {
			return nil, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin recovery: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	nowStr := store.FormatTime(s.now())
	id, tokens := "", int64(0)
	if existing == nil {
		id = uuid.NewString()
		_, err = tx.ExecContext(ctx, `
			INSERT INTO users (id, email, display_name, role, auth_provider, password_hash, enabled, created_at, updated_at)
			VALUES (?, ?, ?, 'admin', 'local', ?, 1, ?, ?)`, id, email, email, hash, nowStr, nowStr)
	} else {
		id = existing.ID
		_, err = tx.ExecContext(ctx, `UPDATE users SET role = 'admin', failed_login_count = 0, locked_until = '' WHERE id = ?`, id)
		if err == nil && !federated {
			_, err = tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
		}
		if err == nil && resetMFA && !federated {
			_, err = tx.ExecContext(ctx, `
				UPDATE users SET totp_enabled = 0, totp_secret_ct = NULL, totp_secret_nonce = NULL, totp_last_step = 0 WHERE id = ?`, id)
		}
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, id)
		}
		if err == nil {
			tokens, err = revokeAPITokens(ctx, tx, id, nowStr)
		}
	}
	if err == nil {
		err = markAccessValidated(ctx, tx, id, recoveryActor, "Administrator access recovered from the server", nowStr)
	}
	if err != nil {
		return nil, fmt.Errorf("recover administrator: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit recovery: %w", err)
	}

	if s.audit != nil {
		details := map[string]any{"target_user_id": id, "target_user_email": email, "created": existing == nil, "mfa_reset": resetMFA && !federated}
		if existing != nil {
			details["previous_role"] = string(existing.Role)
			details["previously_enabled"] = existing.Enabled
			details["tokens_revoked"] = tokens
		}
		if _, err := s.audit.Record(ctx, audit.Entry{
			Action: "user.admin_recovered", Outcome: "success", Severity: "critical", ActorEmail: recoveryActor,
			Reason: "Administrator access recovered from the server's command line", Details: details,
		}); err != nil {
			return nil, fmt.Errorf("access was recovered but could not be recorded in the audit ledger: %w", err)
		}
	}
	return s.GetUserByID(ctx, id)
}
