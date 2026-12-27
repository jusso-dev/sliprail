package pam

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// CommandPolicyImportItem defines a portable, declarative SSH command guardrail rule for GitOps sync.
type CommandPolicyImportItem struct {
	Name       string              `json:"name"`
	Pattern    string              `json:"pattern"`
	Action     CommandPolicyAction `json:"action"`
	Reason     string              `json:"reason"`
	MaxEAMTier *int                `json:"max_eam_tier,omitempty"`
	Enabled    *bool               `json:"enabled,omitempty"`
}

// CommandPolicyExportBundle is a portable declarative snapshot of custom SSH command guardrails.
type CommandPolicyExportBundle struct {
	SchemaVersion int                       `json:"schema_version"`
	ExportedAt    string                    `json:"exported_at"`
	Organisation  string                    `json:"organisation"`
	Policies      []CommandPolicyImportItem `json:"policies"`
}

// CommandPolicyImportResult reports created, updated, or rejected rules during declarative import.
type CommandPolicyImportResult struct {
	DryRun  bool     `json:"dry_run"`
	Created []string `json:"created"`
	Updated []string `json:"updated"`
	Errors  []string `json:"errors,omitempty"`
}

// ExportCommandPoliciesBundle returns a portable GitOps JSON snapshot of all custom command guardrails.
func (s *Service) ExportCommandPoliciesBundle(ctx context.Context, orgName string) (CommandPolicyExportBundle, error) {
	policies, err := s.ListCommandPolicies(ctx)
	if err != nil {
		return CommandPolicyExportBundle{}, err
	}
	items := make([]CommandPolicyImportItem, 0, len(policies))
	for _, p := range policies {
		tier := p.MaxEAMTier
		en := p.Enabled
		items = append(items, CommandPolicyImportItem{
			Name:       p.Name,
			Pattern:    p.Pattern,
			Action:     p.Action,
			Reason:     p.Reason,
			MaxEAMTier: &tier,
			Enabled:    &en,
		})
	}
	return CommandPolicyExportBundle{
		SchemaVersion: 1,
		ExportedAt:    store.FormatTime(s.nowUTC()),
		Organisation:  orgName,
		Policies:      items,
	}, nil
}

// ImportCommandPoliciesBundle validates all supplied command guardrail rules upfront and idempotently
// creates or updates them by unique name. When dryRun is true, no database writes are performed.
func (s *Service) ImportCommandPoliciesBundle(
	ctx context.Context,
	actor *auth.User,
	clientIP string,
	items []CommandPolicyImportItem,
	dryRun bool,
) (CommandPolicyImportResult, error) {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return CommandPolicyImportResult{}, ErrForbidden
	}
	if items == nil { // an empty list is what a server without rules exports, and an import never deletes a rule
		return CommandPolicyImportResult{}, errors.New("there is no list of command rules in this file (policies)")
	}
	if len(items) > 200 {
		return CommandPolicyImportResult{}, errors.New("declarative policy import cannot exceed 200 policies per request")
	}

	existingList, err := s.ListCommandPolicies(ctx)
	if err != nil {
		return CommandPolicyImportResult{}, err
	}
	byName := make(map[string]CommandPolicy, len(existingList))
	for _, p := range existingList {
		byName[p.Name] = p
	}

	type validatedItem struct {
		name       string
		pattern    string
		action     CommandPolicyAction
		reason     string
		maxEAMTier int
		enabled    bool
		existingID string
	}

	res := CommandPolicyImportResult{
		DryRun:  dryRun,
		Created: make([]string, 0),
		Updated: make([]string, 0),
	}

	validated := make([]validatedItem, 0, len(items))
	seen := make(map[string]bool, len(items))

	// Phase 1: Validate every rule upfront (fail all-or-nothing before mutating).
	for i, raw := range items {
		name, pattern, reason, act, tier, vErr := validateCommandPolicyFields(raw.Name, raw.Pattern, raw.Reason, raw.Action, raw.MaxEAMTier)
		if vErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d] (%s): %v", i, strings.TrimSpace(raw.Name), vErr))
			continue
		}
		if seen[name] {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d] (%s): duplicate policy name in import payload", i, name))
			continue
		}
		seen[name] = true
		enabled := true
		if raw.Enabled != nil {
			enabled = *raw.Enabled
		}

		v := validatedItem{
			name:       name,
			pattern:    pattern,
			action:     act,
			reason:     reason,
			maxEAMTier: tier,
			enabled:    enabled,
		}
		if existing, ok := byName[name]; ok {
			v.existingID = existing.ID
			res.Updated = append(res.Updated, name)
		} else {
			res.Created = append(res.Created, name)
		}
		validated = append(validated, v)
	}

	if len(res.Errors) > 0 {
		return res, fmt.Errorf("validation failed for %d policy rule(s): %s", len(res.Errors), strings.Join(res.Errors, "; "))
	}
	if dryRun {
		return res, nil
	}

	// Phase 2: Atomic transaction applying creates and updates.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin policy import transaction: %w", err)
	}
	nowStr := store.FormatTime(s.nowUTC())
	for _, v := range validated {
		enInt := 0
		if v.enabled {
			enInt = 1
		}
		if v.existingID != "" {
			updRes, err := tx.ExecContext(ctx, `
				UPDATE command_policies
				SET pattern = ?, action = ?, reason = ?, max_eam_tier = ?, enabled = ?
				WHERE id = ?`,
				v.pattern, string(v.action), v.reason, v.maxEAMTier, enInt, v.existingID,
			)
			if err != nil {
				_ = tx.Rollback()
				return res, fmt.Errorf("update command policy %q: %w", v.name, err)
			}
			if n, raErr := updRes.RowsAffected(); raErr == nil && n == 0 {
				_ = tx.Rollback()
				return res, fmt.Errorf("command policy %q was deleted concurrently during import; retry import", v.name)
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO command_policies (id, name, pattern, action, reason, max_eam_tier, enabled, created_by, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				uuid.NewString(), v.name, v.pattern, string(v.action), v.reason, v.maxEAMTier, enInt, actor.Email, nowStr,
			); err != nil {
				_ = tx.Rollback()
				return res, fmt.Errorf("insert command policy %q: %w", v.name, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit policy import transaction: %w", err)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "policies.command_imported",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"created_count": len(res.Created),
				"updated_count": len(res.Updated),
				"created":       res.Created,
				"updated":       res.Updated,
			},
		})
	}
	return res, nil
}
