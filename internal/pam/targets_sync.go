package pam

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// TargetExportBundle is a portable, secret-free declarative inventory snapshot suitable for GitOps.
type TargetExportBundle struct {
	SchemaVersion int           `json:"schema_version"`
	ExportedAt    string        `json:"exported_at"`
	Organisation  string        `json:"organisation"`
	Targets       []TargetInput `json:"targets"`
}

// TargetImportResult reports created, updated, or rejected targets during declarative import.
type TargetImportResult struct {
	DryRun  bool     `json:"dry_run"`
	Created []string `json:"created"`
	Updated []string `json:"updated"`
	Errors  []string `json:"errors,omitempty"`
	// Changes says what is different for each target in Updated that is not the same as before.
	Changes []TargetImportChange `json:"changes,omitempty"`
}

// TargetImportChange is what an import changes about one target.
type TargetImportChange struct {
	Name           string               `json:"name"`
	Settings       map[string][2]string `json:"settings"`        // the old and the new value of each
	ApprovalsEnded int                  `json:"approvals_ended"` // access that has to be approved again
}

// ExportTargetsBundle returns a secret-free declarative target inventory payload.
func (s *Service) ExportTargetsBundle(ctx context.Context, orgName string) (TargetExportBundle, error) {
	targets, err := s.ListTargets(ctx)
	if err != nil {
		return TargetExportBundle{}, err
	}
	items := make([]TargetInput, 0, len(targets))
	for _, t := range targets {
		useSSHCA := t.UseSSHCA
		reqApp := t.RequireApproval
		allowBG := t.AllowBreakGlass
		reqTicket := t.RequireTicket
		excl := t.ExclusiveSession
		enabled := t.Enabled
		idleOverride := t.IdleTimeoutMinutes
		items = append(items, TargetInput{
			Name:               t.Name,
			Protocol:           t.Protocol,
			Hostname:           t.Hostname,
			Port:               t.Port,
			Description:        t.Description,
			Environment:        t.Environment,
			EAMTier:            t.EAMTier,
			NetworkPath:        t.NetworkPath,
			BlakTailNode:       t.BlakTailNode,
			BlakTailTags:       t.BlakTailTags,
			HostKeyFingerprint: t.HostKeyFingerprint,
			CredentialID:       t.CredentialID,
			UseSSHCA:           &useSSHCA,
			SSHCertPrincipal:   t.SSHCertPrincipal,
			AllowedDays:        t.AllowedDays,
			WindowStart:        t.WindowStart,
			WindowEnd:          t.WindowEnd,
			WindowTimezone:     t.WindowTimezone,
			AllowedCIDRs:       t.AllowedCIDRs,
			AllowedPrincipals:  t.AllowedPrincipals,
			Approvers:          &t.Approvers,
			MaxDurationMinutes: t.MaxDurationMinutes,
			IdleTimeoutMinutes: &idleOverride,
			RequireApproval:    &reqApp,
			ApprovalsRequired:  t.ApprovalsRequired,
			AllowBreakGlass:    &allowBG,
			RequireTicket:      &reqTicket,
			ExclusiveSession:   &excl,
			Tags:               t.Tags,
			Metadata:           t.Metadata,
			Enabled:            &enabled,
		})
	}
	return TargetExportBundle{
		SchemaVersion: 1,
		ExportedAt:    store.FormatTime(s.nowUTC()),
		Organisation:  orgName,
		Targets:       items,
	}, nil
}

func (r *TargetImportResult) addChange(before, after Target, ended int) {
	changed, changes := changedTargetFields(before, after)
	if len(changed) > 0 {
		r.Changes = append(r.Changes, TargetImportChange{Name: after.Name, Settings: changes, ApprovalsEnded: ended})
	}
}

// ImportTargetsBundle validates all supplied targets upfront and idempotently creates or updates
// them by target name. When dryRun is true, no database writes are performed.
func (s *Service) ImportTargetsBundle(ctx context.Context, actor *auth.User, clientIP string, inputs []TargetInput, dryRun bool) (TargetImportResult, error) {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return TargetImportResult{}, ErrForbidden
	}
	if inputs == nil { // an empty list is what a server without targets exports, and an import never deletes a target
		return TargetImportResult{}, errors.New("there is no list of targets in this file (targets)")
	}
	if len(inputs) > 500 {
		return TargetImportResult{}, errors.New("declarative import cannot exceed 500 targets per request")
	}

	existingList, err := s.ListTargets(ctx)
	if err != nil {
		return TargetImportResult{}, err
	}
	byName := make(map[string]Target, len(existingList))
	for _, t := range existingList {
		byName[t.Name] = t
	}

	res := TargetImportResult{
		DryRun:  dryRun,
		Created: make([]string, 0),
		Updated: make([]string, 0),
	}

	// Pre-load known credential IDs so missing foreign-key references fail upfront in Phase 1.
	knownCreds := make(map[string]bool)
	cRows, cErr := s.db.QueryContext(ctx, `SELECT id FROM credentials`)
	if cErr != nil {
		return TargetImportResult{}, fmt.Errorf("load credentials for import validation: %w", cErr)
	}
	for cRows.Next() {
		var cid string
		if err := cRows.Scan(&cid); err != nil {
			cRows.Close()
			return TargetImportResult{}, fmt.Errorf("scan credential id: %w", err)
		}
		knownCreds[cid] = true
	}
	cRows.Close()
	if err := cRows.Err(); err != nil {
		return TargetImportResult{}, fmt.Errorf("iterate credential ids: %w", err)
	}

	type plannedTarget struct {
		isUpdate bool
		target   Target
	}
	planned := make([]plannedTarget, 0, len(inputs))
	plannedCreated := make([]string, 0)
	plannedUpdated := make([]string, 0)
	now := s.nowUTC()
	nowStr := store.FormatTime(now)

	// Phase 1: Validate every target entry upfront (fail all-or-nothing before mutating).
	seenNames := make(map[string]bool, len(inputs))
	for i, in := range inputs {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d]: target name is required", i))
			continue
		}
		if seenNames[name] {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d] (%s): duplicate target name in import payload", i, name))
			continue
		}
		seenNames[name] = true
		existing, exists := byName[name]
		var normalised Target
		var vErr error
		if exists {
			normalised, vErr = mergeTargetUpdate(existing, in, now)
		} else {
			normalised, vErr = normaliseTargetInput(in, true)
			normalised.ID = uuid.NewString()
			normalised.CreatedAt = nowStr
			normalised.UpdatedAt = nowStr
		}
		if vErr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d] (%s): %v", i, name, vErr))
			continue
		}
		if cid := strings.TrimSpace(normalised.CredentialID); cid != "" && !knownCreds[cid] {
			res.Errors = append(res.Errors, fmt.Sprintf("item[%d] (%s): referenced credential_id %q does not exist", i, name, cid))
			continue
		}
		planned = append(planned, plannedTarget{isUpdate: exists, target: normalised})
		if exists {
			plannedUpdated = append(plannedUpdated, name)
		} else {
			plannedCreated = append(plannedCreated, name)
		}
	}

	if len(res.Errors) > 0 {
		return res, fmt.Errorf("validation failed for %d target(s): %s", len(res.Errors), strings.Join(res.Errors, "; "))
	}
	if dryRun {
		res.Created = plannedCreated
		res.Updated = plannedUpdated
		for _, p := range planned {
			if !p.isUpdate {
				continue
			}
			before := byName[p.target.Name]
			ending, _, err := approvalsThatEnd(ctx, s.db, before, p.target)
			if err != nil {
				return TargetImportResult{}, err
			}
			res.addChange(before, p.target, len(ending))
		}
		return res, nil
	}

	// Phase 2: Atomic transaction applying all creates and updates (zero partial writes on failure).
	type endedAccess struct {
		requests []AccessRequest
		reason   string
	}
	var ended []endedAccess
	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		events := make([]audit.Entry, 0, len(planned)+1)
		for _, p := range planned {
			if !p.isUpdate {
				if err := insertTargetRow(ctx, tx, p.target); err != nil {
					return nil, fmt.Errorf("create target %q: %w", p.target.Name, err)
				}
				events = append(events, targetCreated(actor, clientIP, p.target))
				continue
			}
			before := byName[p.target.Name]
			if changed, _ := changedTargetFields(before, p.target); len(changed) == 0 {
				continue // or the edit form that someone has open would be out of date for no reason
			}
			requests, reason, err := saveTargetChange(ctx, tx, before, p.target)
			if err != nil {
				return nil, fmt.Errorf("update target %q: %w", p.target.Name, err)
			}
			ended = append(ended, endedAccess{requests, reason})
			res.addChange(before, p.target, len(requests))
			events = append(events, targetUpdated(actor, clientIP, before, p.target, len(requests)))
		}
		return append(events, audit.Entry{
			Action:     "targets.imported",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"created_count": len(plannedCreated),
				"updated_count": len(plannedUpdated),
				"created":       plannedCreated,
				"updated":       plannedUpdated,
			},
		}), nil
	})
	if err != nil {
		return res, err
	}
	res.Created = plannedCreated
	res.Updated = plannedUpdated
	for _, e := range ended {
		for _, req := range e.requests {
			s.closeRevoked(context.WithoutCancel(ctx), actor, clientIP, req, e.reason)
		}
	}
	return res, nil
}
