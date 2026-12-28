package pam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

const settingKeyGlobalFreeze = "global_freeze"

// ErrSystemFrozen is returned when a privileged access operation is blocked by an active emergency freeze.
var ErrSystemFrozen = errors.New("an administrator has frozen all access")

// FreezeState tracks global incident-response lockdown state persisted in SQLite.
type FreezeState struct {
	Frozen          bool   `json:"frozen"`
	BlockBreakGlass bool   `json:"block_break_glass"`
	Reason          string `json:"reason,omitempty"`
	ActivatedBy     string `json:"activated_by,omitempty"`
	ActivatedAt     string `json:"activated_at,omitempty"`
}

// GetFreezeState loads the persisted global emergency access freeze state.
func (s *Service) GetFreezeState(ctx context.Context) (FreezeState, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value_json FROM system_settings WHERE key = ?`, settingKeyGlobalFreeze).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return FreezeState{Frozen: false}, nil
	}
	if err != nil {
		return FreezeState{}, fmt.Errorf("load freeze state: %w", err)
	}
	var state FreezeState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return FreezeState{}, fmt.Errorf("decode freeze state: %w", err)
	}
	return state, nil
}

// EnableFreeze activates global privileged access lockdown, optionally killing all active sessions immediately.
func (s *Service) EnableFreeze(ctx context.Context, actor *auth.User, clientIP, reason string, killActiveSessions, blockBreakGlass bool) (FreezeState, int, error) {
	ctx = context.WithoutCancel(ctx) // finish and log this even if the caller hangs up
	if actor == nil || actor.Role != auth.RoleAdmin {
		return FreezeState{}, 0, ErrForbidden
	}
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) < 5 {
		return FreezeState{}, 0, errors.New("freeze reason must be at least 5 characters")
	}
	if len([]rune(reason)) > 500 {
		return FreezeState{}, 0, errors.New("freeze reason cannot exceed 500 characters")
	}

	nowStr := store.FormatTime(s.nowUTC())
	state := FreezeState{
		Frozen:          true,
		BlockBreakGlass: blockBreakGlass,
		Reason:          reason,
		ActivatedBy:     actor.Email,
		ActivatedAt:     nowStr,
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return FreezeState{}, 0, fmt.Errorf("marshal freeze state: %w", err)
	}

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value_json, updated_by, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		settingKeyGlobalFreeze, string(encoded), actor.Email, nowStr,
	)
	if err != nil {
		if killActiveSessions && s.terminator != nil { // the part that needs no disk
			ended := s.terminator.KillAll(actor.Email, "Emergency access freeze: "+reason)
			return FreezeState{}, ended, notSaved(fmt.Sprintf("The freeze is not on. Open connections that were cut: %d.", ended), err)
		}
		return FreezeState{}, 0, notSaved("The freeze is not on.", err)
	}

	killed := 0
	if killActiveSessions {
		s.SaveEndedSessions(ctx) // or they would count as killed
		killReason := "Emergency access freeze: " + reason
		var activeSessionIDs []string
		if s.certRevokeHook != nil {
			if sRows, qErr := s.db.QueryContext(ctx, `SELECT id FROM pam_sessions WHERE status = 'active'`); qErr == nil {
				for sRows.Next() {
					var sid string
					if sRows.Scan(&sid) == nil {
						activeSessionIDs = append(activeSessionIDs, sid)
					}
				}
				sRows.Close()
			}
		}
		if s.terminator != nil {
			killed = s.terminator.KillAll(actor.Email, killReason)
		}
		for _, sid := range activeSessionIDs {
			s.certRevokeHook(ctx, actor, clientIP, sid, "", "Auto-revoked on emergency freeze: "+reason)
		}
		res, updErr := s.db.ExecContext(ctx, `
			UPDATE pam_sessions
			SET status = 'killed',
				ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
				terminated_by = ?,
				termination_reason = ?
			WHERE status = 'active'`,
			nowStr, actor.Email, killReason,
		)
		if updErr == nil {
			if n, _ := res.RowsAffected(); int(n) > killed {
				killed = int(n)
			}
		}
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "system.freeze_enabled",
			Outcome:    "success",
			Severity:   "critical",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"block_break_glass":    blockBreakGlass,
				"kill_active_sessions": killActiveSessions,
				"sessions_killed":      killed,
			},
		})
	}
	return state, killed, nil
}

// LiftFreeze deactivates global privileged access lockdown and records a high-severity audit event.
func (s *Service) LiftFreeze(ctx context.Context, actor *auth.User, clientIP, reason string) (FreezeState, error) {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return FreezeState{}, ErrForbidden
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "Incident lockdown lifted by administrator"
	}
	if len([]rune(reason)) > 500 {
		return FreezeState{}, errors.New("lift reason cannot exceed 500 characters")
	}

	nowStr := store.FormatTime(s.nowUTC())
	state := FreezeState{Frozen: false}
	encoded, _ := json.Marshal(state)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO system_settings (key, value_json, updated_by, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		settingKeyGlobalFreeze, string(encoded), actor.Email, nowStr,
	)
	if err != nil {
		return FreezeState{}, fmt.Errorf("clear freeze state: %w", err)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "system.freeze_lifted",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Reason:     reason,
		})
	}
	return state, nil
}
