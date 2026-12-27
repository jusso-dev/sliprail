package pam

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// CommandPolicyAction controls what Sliprail does when an SSH command matches a guardrail rule.
type CommandPolicyAction string

const (
	PolicyActionAlert CommandPolicyAction = "alert"
	PolicyActionKill  CommandPolicyAction = "kill"
)

// ErrPolicyNotFound is returned when a command policy ID does not exist.
var ErrPolicyNotFound = errors.New("command policy not found")

// CommandPolicy defines an organisation-configurable SSH command guardrail rule.
type CommandPolicy struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Pattern    string              `json:"pattern"`
	Action     CommandPolicyAction `json:"action"`
	Reason     string              `json:"reason"`
	MaxEAMTier int                 `json:"max_eam_tier"`
	Enabled    bool                `json:"enabled"`
	CreatedBy  string              `json:"created_by,omitempty"`
	CreatedAt  string              `json:"created_at"`
}

// CreateCommandPolicyInput holds fields for creating a custom command guardrail policy.
type CreateCommandPolicyInput struct {
	Name       string              `json:"name"`
	Pattern    string              `json:"pattern"`
	Action     CommandPolicyAction `json:"action"`
	Reason     string              `json:"reason"`
	MaxEAMTier *int                `json:"max_eam_tier,omitempty"`
}

// ListCommandPolicies returns all custom command guardrail rules ordered by name.
func (s *Service) ListCommandPolicies(ctx context.Context) ([]CommandPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, pattern, action, reason, max_eam_tier, enabled, created_by, created_at
		FROM command_policies
		ORDER BY action DESC, name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list command policies: %w", err)
	}
	defer rows.Close()

	out := make([]CommandPolicy, 0)
	for rows.Next() {
		var p CommandPolicy
		var act string
		var en int
		if err := rows.Scan(&p.ID, &p.Name, &p.Pattern, &act, &p.Reason, &p.MaxEAMTier, &en, &p.CreatedBy, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.Action = CommandPolicyAction(act)
		p.Enabled = en == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

func validateCommandPolicyFields(rawName, rawPattern, rawReason string, rawAction CommandPolicyAction, maxTierPtr *int) (name, pattern, reason string, action CommandPolicyAction, maxTier int, err error) {
	name = strings.TrimSpace(rawName)
	pattern = strings.TrimSpace(rawPattern)
	reason = strings.TrimSpace(rawReason)
	if name == "" || pattern == "" || reason == "" {
		return "", "", "", "", 0, errors.New("name, pattern, and reason are required")
	}
	if len([]rune(name)) > 128 || containsControlRune(name) {
		return "", "", "", "", 0, errors.New("policy name must be <= 128 characters and contain no control characters")
	}
	if len([]rune(reason)) > 500 || containsControlRune(reason) {
		return "", "", "", "", 0, errors.New("policy reason must be <= 500 characters and contain no control characters")
	}
	if len(pattern) > 256 || containsControlRune(pattern) {
		return "", "", "", "", 0, errors.New("regex pattern must be <= 256 characters and contain no control characters")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", "", "", "", 0, fmt.Errorf("invalid regex pattern: %w", err)
	}
	action = rawAction
	if action == "" {
		action = PolicyActionAlert
	}
	if action != PolicyActionAlert && action != PolicyActionKill {
		return "", "", "", "", 0, fmt.Errorf("unsupported policy action %q (expected alert or kill)", action)
	}
	if action == PolicyActionKill && re.MatchString("") {
		return "", "", "", "", 0, errors.New("kill policy regex must not match an empty string (too broad; would terminate every command)")
	}
	maxTier = 2
	if maxTierPtr != nil {
		maxTier = *maxTierPtr
	}
	if maxTier < 0 || maxTier > 2 {
		return "", "", "", "", 0, errors.New("max_eam_tier must be 0, 1, or 2")
	}
	return name, pattern, reason, action, maxTier, nil
}

// CreateCommandPolicy validates and persists a custom regex command guardrail policy.
func (s *Service) CreateCommandPolicy(ctx context.Context, actor *auth.User, clientIP string, in CreateCommandPolicyInput) (CommandPolicy, error) {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return CommandPolicy{}, ErrForbidden
	}
	name, pattern, reason, action, maxTier, err := validateCommandPolicyFields(in.Name, in.Pattern, in.Reason, in.Action, in.MaxEAMTier)
	if err != nil {
		return CommandPolicy{}, err
	}

	p := CommandPolicy{
		ID:         uuid.NewString(),
		Name:       name,
		Pattern:    pattern,
		Action:     action,
		Reason:     reason,
		MaxEAMTier: maxTier,
		Enabled:    true,
		CreatedBy:  actor.Email,
		CreatedAt:  store.FormatTime(s.nowUTC()),
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO command_policies (id, name, pattern, action, reason, max_eam_tier, enabled, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		p.ID, p.Name, p.Pattern, string(p.Action), p.Reason, p.MaxEAMTier, p.CreatedBy, p.CreatedAt,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return CommandPolicy{}, fmt.Errorf("command policy name %q already exists", p.Name)
		}
		return CommandPolicy{}, fmt.Errorf("insert command policy: %w", err)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "policy.command_created",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"policy_id":    p.ID,
				"policy_name":  p.Name,
				"action":       string(p.Action),
				"max_eam_tier": p.MaxEAMTier,
				"pattern":      p.Pattern,
			},
		})
	}
	return p, nil
}

// DeleteCommandPolicy removes a custom command guardrail rule and audits the change.
func (s *Service) DeleteCommandPolicy(ctx context.Context, actor *auth.User, clientIP, id string) error {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return ErrForbidden
	}
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM command_policies WHERE id = ?`, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrPolicyNotFound
	}
	if err != nil {
		return err
	}
	delRes, err := s.db.ExecContext(ctx, `DELETE FROM command_policies WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete command policy: %w", err)
	}
	if n, raErr := delRes.RowsAffected(); raErr == nil && n == 0 {
		return ErrPolicyNotFound
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "policy.command_deleted",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"policy_id":   id,
				"policy_name": name,
			},
		})
	}
	return nil
}
