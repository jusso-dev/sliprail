package pam

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Protocol enumerates supported privileged target protocols.
type Protocol string

const (
	ProtocolSSH        Protocol = "ssh"
	ProtocolRDP        Protocol = "rdp"
	ProtocolKubernetes Protocol = "kubernetes"
	ProtocolCloudCLI   Protocol = "cloud_cli"
)

// Environment classifies deployment criticality.
type Environment string

const (
	EnvProduction  Environment = "production"
	EnvStaging     Environment = "staging"
	EnvDevelopment Environment = "development"
)

// NetworkPath indicates whether Sliprail reaches the target directly or via BlakTail private overlay.
type NetworkPath string

const (
	NetworkPathDirect   NetworkPath = "direct"
	NetworkPathBlakTail NetworkPath = "blaktail"
)

var (
	ErrTargetNotFound        = errors.New("target not found")
	ErrRequestNotFound       = errors.New("access request not found")
	ErrSessionNotFound       = errors.New("session not found")
	ErrSelfApproval          = errors.New("someone else must decide on your own request")
	ErrAlreadyApprovedByUser = errors.New("you have already approved this request, so someone else must approve it too")
	ErrGrantInvalid          = errors.New("this access is not active, or its time has ended")
	ErrGrantNotYetActive     = errors.New("this access has not started yet")
	ErrForbidden             = errors.New("your role does not allow this")
	ErrInvalidState          = errors.New("this has changed in the meantime, so refresh the page and look again")
)

// Target represents a managed infrastructure resource registered in Sliprail.
type Target struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Protocol           Protocol          `json:"protocol"`
	Hostname           string            `json:"hostname"`
	Port               int               `json:"port"`
	Description        string            `json:"description,omitempty"`
	Environment        Environment       `json:"environment"`
	EAMTier            int               `json:"eam_tier"`
	NetworkPath        NetworkPath       `json:"network_path"`
	BlakTailNode       string            `json:"blaktail_node,omitempty"`
	BlakTailTags       []string          `json:"blaktail_tags,omitempty"`
	HostKeyFingerprint string            `json:"host_key_fingerprint,omitempty"`
	CredentialID       string            `json:"credential_id,omitempty"`
	UseSSHCA           bool              `json:"use_ssh_ca"`
	SSHCertPrincipal   string            `json:"ssh_cert_principal,omitempty"`
	AllowedDays        string            `json:"allowed_days,omitempty"`
	WindowStart        string            `json:"window_start,omitempty"`
	WindowEnd          string            `json:"window_end,omitempty"`
	WindowTimezone     string            `json:"window_timezone,omitempty"`
	AllowedCIDRs       string            `json:"allowed_cidrs,omitempty"`
	AllowedPrincipals  string            `json:"allowed_principals,omitempty"`
	Approvers          string            `json:"approvers,omitempty"`
	MaxDurationMinutes int               `json:"max_duration_minutes"`
	IdleTimeoutMinutes int               `json:"idle_timeout_minutes,omitempty"`
	RequireApproval    bool              `json:"require_approval"`
	ApprovalsRequired  int               `json:"approvals_required"`
	AllowBreakGlass    bool              `json:"allow_break_glass"`
	RequireTicket      bool              `json:"require_ticket"`
	ExclusiveSession   bool              `json:"exclusive_session"`
	Tags               []string          `json:"tags,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	Enabled            bool              `json:"enabled"`
	CreatedAt          string            `json:"created_at"`
	UpdatedAt          string            `json:"updated_at"`
	// ApprovalsEnded says how many approvals a change has just ended. It is not stored.
	ApprovalsEnded int `json:"approvals_ended,omitempty"`
}

// TargetInput holds fields for creating or updating a target.
type TargetInput struct {
	Name               string            `json:"name"`
	Protocol           Protocol          `json:"protocol"`
	Hostname           string            `json:"hostname"`
	Port               int               `json:"port"`
	Description        string            `json:"description,omitempty"`
	Environment        Environment       `json:"environment"`
	EAMTier            int               `json:"eam_tier"`
	NetworkPath        NetworkPath       `json:"network_path"`
	BlakTailNode       string            `json:"blaktail_node,omitempty"`
	BlakTailTags       []string          `json:"blaktail_tags,omitempty"`
	HostKeyFingerprint string            `json:"host_key_fingerprint,omitempty"`
	CredentialID       string            `json:"credential_id,omitempty"`
	UseSSHCA           *bool             `json:"use_ssh_ca,omitempty"`
	SSHCertPrincipal   string            `json:"ssh_cert_principal,omitempty"`
	AllowedDays        string            `json:"allowed_days,omitempty"`
	WindowStart        string            `json:"window_start,omitempty"`
	WindowEnd          string            `json:"window_end,omitempty"`
	WindowTimezone     string            `json:"window_timezone,omitempty"`
	AllowedCIDRs       string            `json:"allowed_cidrs,omitempty"`
	AllowedPrincipals  string            `json:"allowed_principals,omitempty"`
	Approvers          *string           `json:"approvers,omitempty"`
	MaxDurationMinutes int               `json:"max_duration_minutes"`
	IdleTimeoutMinutes *int              `json:"idle_timeout_minutes,omitempty"`
	RequireApproval    *bool             `json:"require_approval,omitempty"`
	ApprovalsRequired  int               `json:"approvals_required,omitempty"`
	AllowBreakGlass    *bool             `json:"allow_break_glass,omitempty"`
	RequireTicket      *bool             `json:"require_ticket,omitempty"`
	ExclusiveSession   *bool             `json:"exclusive_session,omitempty"`
	Tags               []string          `json:"tags,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	Enabled            *bool             `json:"enabled,omitempty"`
	// UpdatedAt is the version of the target that an edit is based on. If someone has changed the target since, the
	// edit is refused, because it would undo that change. Without it, the edit applies to the present version.
	UpdatedAt string `json:"updated_at,omitempty"`
}

// Service manages targets, JIT access requests, sessions, and automatic expiry.
type Service struct {
	db                *sql.DB
	audit             *audit.Logger
	allowSelfApproval bool
	terminator        SessionTerminator
	ticketSecret      []byte
	nowFn             func() time.Time
	pendingRequestTTL time.Duration
	ticketPatternRaw  string
	ticketPattern     *regexp.Regexp
	recordingsDir     string
	certRevokeHook    func(ctx context.Context, actor *auth.User, clientIP, sessionID, grantID, reason string)

	recordingKeys     *recfile.Keys
	encryptRecordings bool

	unsavedMu sync.Mutex
	unsaved   []func(context.Context) error // ends of sessions, see SaveEndedSessions
}

// SetRecordingsDir configures the canonical recording storage root enforced during retention pruning
// so tampered database rows or symlinks can never remove files outside Sliprail's recordings directory.
func (s *Service) SetRecordingsDir(dir string) {
	s.recordingsDir = strings.TrimSpace(dir)
}

// SetCertRevocationHook attaches an optional callback invoked when a session is killed or a grant is revoked,
// enabling automatic OpenSSH User CA KRL revocation of any ephemeral certificates tied to that session or grant.
func (s *Service) SetCertRevocationHook(fn func(ctx context.Context, actor *auth.User, clientIP, sessionID, grantID, reason string)) {
	s.certRevokeHook = fn
}

// SetTicketPattern configures an optional organisation-wide RE2 regex validating
// ITSM change and incident ticket references on standard and break-glass requests.
func (s *Service) SetTicketPattern(pattern string) error {
	p := strings.TrimSpace(pattern)
	if p == "" {
		s.ticketPatternRaw = ""
		s.ticketPattern = nil
		return nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return fmt.Errorf("compile ticket pattern: %w", err)
	}
	s.ticketPatternRaw = p
	s.ticketPattern = re
	return nil
}

func (s *Service) validateTicketRef(ticketRef string) error {
	if s.ticketPattern == nil || ticketRef == "" {
		return nil
	}
	if !s.ticketPattern.MatchString(ticketRef) {
		return fmt.Errorf("ticket reference %q does not match organisation ITSM policy (%s)", ticketRef, s.ticketPatternRaw)
	}
	return nil
}

// SetPendingRequestTTL configures how long unapproved immediate pending JIT requests remain open
// before the background reaper expires them automatically (defaults to 24h).
func (s *Service) SetPendingRequestTTL(ttl time.Duration) {
	if ttl > 0 {
		s.pendingRequestTTL = ttl
	}
}

func (s *Service) getPendingRequestTTL() time.Duration {
	if s.pendingRequestTTL > 0 {
		return s.pendingRequestTTL
	}
	return 24 * time.Hour
}

// SetClock overrides the service clock (useful in deterministic maintenance-window tests).
func (s *Service) SetClock(fn func() time.Time) {
	s.nowFn = fn
}

func (s *Service) nowUTC() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return store.NowUTC()
}

// SessionTerminator kills active proxy sessions when a grant expires, is revoked, or an approver triggers the kill switch.
type SessionTerminator interface {
	KillSession(sessionID, actorEmail, reason string, expired bool) bool
	KillByGrant(grantID, actorEmail, reason string, expired bool) int
	KillAll(actorEmail, reason string) int
}

// NewService constructs the PAM domain service.
func NewService(st *store.Store, auditLog *audit.Logger, allowSelfApproval bool, ticketSecret []byte) *Service {
	secretCopy := append([]byte(nil), ticketSecret...)
	keys, _ := recfile.NewKeys(secretCopy) // nil without a vault key, as in some tests
	return &Service{
		db:                st.DB(),
		audit:             auditLog,
		allowSelfApproval: allowSelfApproval,
		ticketSecret:      secretCopy,
		recordingKeys:     keys,
		encryptRecordings: keys != nil,
	}
}

// SetSessionTerminator binds the live session registry to the PAM service.
func (s *Service) SetSessionTerminator(t SessionTerminator) {
	s.terminator = t
}

type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func insertTargetRow(ctx context.Context, exec sqlExecer, t Target) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(t.Tags))
	btTagsJSON, _ := json.Marshal(nonNilSlice(t.BlakTailTags))
	metaJSON, _ := json.Marshal(nonNilMap(t.Metadata))

	var credID any
	if t.CredentialID != "" {
		credID = t.CredentialID
	}

	_, err := exec.ExecContext(ctx, `
		INSERT INTO targets (
			id, name, protocol, hostname, port, description, environment, eam_tier,
			network_path, blaktail_node, blaktail_tags, host_key_fingerprint, credential_id,
			use_ssh_ca, ssh_cert_principal, allowed_days, window_start, window_end, window_timezone, allowed_cidrs, allowed_principals, approvers,
			max_duration_minutes, idle_timeout_minutes, require_approval, approvals_required, allow_break_glass,
			require_ticket, exclusive_session, tags, metadata_json, enabled, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, string(t.Protocol), t.Hostname, t.Port, t.Description, string(t.Environment), t.EAMTier,
		string(t.NetworkPath), t.BlakTailNode, string(btTagsJSON), t.HostKeyFingerprint, credID,
		boolToInt(t.UseSSHCA), t.SSHCertPrincipal, t.AllowedDays, t.WindowStart, t.WindowEnd, t.WindowTimezone, t.AllowedCIDRs, t.AllowedPrincipals, t.Approvers,
		t.MaxDurationMinutes, t.IdleTimeoutMinutes, boolToInt(t.RequireApproval), t.ApprovalsRequired, boolToInt(t.AllowBreakGlass),
		boolToInt(t.RequireTicket), boolToInt(t.ExclusiveSession), string(tagsJSON), string(metaJSON), boolToInt(t.Enabled), t.CreatedAt, t.UpdatedAt,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return fmt.Errorf("target name %q already exists", t.Name)
		}
		return targetNotSaved("insert", err)
	}
	return nil
}

func mergeTargetUpdate(existing Target, in TargetInput, now time.Time) (Target, error) {
	updated, err := normaliseTargetInput(in, false)
	if err != nil {
		return Target{}, err
	}
	updated.ID = existing.ID
	updated.CreatedAt = existing.CreatedAt
	updated.UpdatedAt = changeTime(existing.UpdatedAt, now)
	if in.RequireApproval == nil {
		updated.RequireApproval = existing.RequireApproval
		if updated.EAMTier == 0 {
			updated.RequireApproval = true
		}
	}
	if in.RequireTicket == nil {
		// Preserve existing require_ticket unless promoting a target into Tier 0 production,
		// where the Essential Eight control-plane guardrail defaults mandatory ITSM tickets on.
		if updated.EAMTier == 0 && updated.Environment == EnvProduction && !(existing.EAMTier == 0 && existing.Environment == EnvProduction) {
			updated.RequireTicket = true
		} else {
			updated.RequireTicket = existing.RequireTicket
		}
	}
	if in.ExclusiveSession == nil {
		updated.ExclusiveSession = existing.ExclusiveSession
	}
	if in.ApprovalsRequired == 0 {
		updated.ApprovalsRequired = existing.ApprovalsRequired
	}
	if in.AllowBreakGlass == nil {
		updated.AllowBreakGlass = existing.AllowBreakGlass
	}
	if in.Enabled == nil {
		updated.Enabled = existing.Enabled
	}
	if in.IdleTimeoutMinutes == nil {
		updated.IdleTimeoutMinutes = existing.IdleTimeoutMinutes
	}
	// Leaving these out keeps them. Send an empty value to clear them.
	if in.Approvers == nil {
		updated.Approvers = existing.Approvers
	}
	if in.Metadata == nil {
		updated.Metadata = existing.Metadata
	}
	if in.BlakTailTags == nil {
		updated.BlakTailTags = existing.BlakTailTags
	}
	if in.UseSSHCA == nil {
		updated.UseSSHCA = existing.UseSSHCA
		if updated.SSHCertPrincipal == "" {
			updated.SSHCertPrincipal = existing.SSHCertPrincipal
		}
	}
	return updated, approversNeeded(updated.Approvers, updated.ApprovalsRequired)
}

func updateTargetRow(ctx context.Context, exec sqlExecer, updated Target) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(updated.Tags))
	btTagsJSON, _ := json.Marshal(nonNilSlice(updated.BlakTailTags))
	metaJSON, _ := json.Marshal(nonNilMap(updated.Metadata))

	var credID any
	if updated.CredentialID != "" {
		credID = updated.CredentialID
	}

	_, err := exec.ExecContext(ctx, `
		UPDATE targets SET
			name = ?, protocol = ?, hostname = ?, port = ?, description = ?,
			environment = ?, eam_tier = ?, network_path = ?, blaktail_node = ?,
			blaktail_tags = ?, host_key_fingerprint = ?, credential_id = ?,
			use_ssh_ca = ?, ssh_cert_principal = ?,
			allowed_days = ?, window_start = ?, window_end = ?, window_timezone = ?, allowed_cidrs = ?, allowed_principals = ?, approvers = ?,
			max_duration_minutes = ?, idle_timeout_minutes = ?, require_approval = ?, approvals_required = ?,
			allow_break_glass = ?, require_ticket = ?, exclusive_session = ?,
			tags = ?, metadata_json = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		updated.Name, string(updated.Protocol), updated.Hostname, updated.Port, updated.Description,
		string(updated.Environment), updated.EAMTier, string(updated.NetworkPath), updated.BlakTailNode,
		string(btTagsJSON), updated.HostKeyFingerprint, credID,
		boolToInt(updated.UseSSHCA), updated.SSHCertPrincipal,
		updated.AllowedDays, updated.WindowStart, updated.WindowEnd, updated.WindowTimezone, updated.AllowedCIDRs, updated.AllowedPrincipals, updated.Approvers,
		updated.MaxDurationMinutes, updated.IdleTimeoutMinutes, boolToInt(updated.RequireApproval), updated.ApprovalsRequired,
		boolToInt(updated.AllowBreakGlass), boolToInt(updated.RequireTicket), boolToInt(updated.ExclusiveSession),
		string(tagsJSON), string(metaJSON), boolToInt(updated.Enabled), updated.UpdatedAt, updated.ID,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return fmt.Errorf("target name %q already exists", updated.Name)
		}
		return targetNotSaved("update", err)
	}
	return nil
}

// CreateTarget validates and stores a new managed target.
func (s *Service) CreateTarget(ctx context.Context, actor *auth.User, clientIP string, in TargetInput) (Target, error) {
	t, err := normaliseTargetInput(in, true)
	if err != nil {
		return Target{}, err
	}
	t.ID = uuid.NewString()
	now := store.FormatTime(s.nowUTC())
	t.CreatedAt = now
	t.UpdatedAt = now

	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		return []audit.Entry{targetCreated(actor, clientIP, t)}, insertTargetRow(ctx, tx, t)
	})
	if err != nil {
		return Target{}, err
	}
	return t, nil
}

// UpdateTarget updates an existing target's configuration.
func (s *Service) UpdateTarget(ctx context.Context, actor *auth.User, clientIP, id string, in TargetInput) (Target, error) {
	existing, err := s.GetTarget(ctx, id)
	if err != nil {
		return Target{}, err
	}
	if in.UpdatedAt != "" && in.UpdatedAt != existing.UpdatedAt {
		return Target{}, ErrTargetChanged // the person had an older version of it on the screen
	}
	updated, err := mergeTargetUpdate(existing, in, s.nowUTC())
	if err != nil {
		return Target{}, err
	}
	var ended []AccessRequest
	var reason string
	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		if ended, reason, err = saveTargetChange(ctx, tx, existing, updated); err != nil {
			return nil, err
		}
		return []audit.Entry{targetUpdated(actor, clientIP, existing, updated, len(ended))}, nil
	})
	if err != nil {
		return Target{}, err
	}
	ctx = context.WithoutCancel(ctx) // the approvals are gone, so end what they opened even if the caller hangs up
	for _, req := range ended {
		s.closeRevoked(ctx, actor, clientIP, req, reason)
	}
	updated.ApprovalsEnded = len(ended)
	return updated, nil
}

// changedTargetFields names the settings that differ, including individual metadata entries such as
// metadata.allow_exec, and gives the old and the new value of each, so a reviewer can see what an edit actually did.
func changedTargetFields(before, after Target) (changed []string, changes map[string][2]string) {
	flatten := func(t Target) map[string]string {
		raw, _ := json.Marshal(t)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		out := make(map[string]string, len(fields)+len(t.Metadata))
		for k, v := range fields {
			if k != "metadata" && k != "updated_at" {
				out[k] = strings.Trim(string(v), `"`)
			}
		}
		for k, v := range t.Metadata {
			out["metadata."+k] = v
		}
		return out
	}
	short := func(v string) string {
		if r := []rune(v); len(r) > 200 { // such as a certificate
			return string(r[:200]) + "..."
		}
		return v
	}
	a, b := flatten(before), flatten(after)
	changed, changes = []string{}, map[string][2]string{}
	keys := maps.Clone(a)
	maps.Copy(keys, b)
	for k := range keys {
		if a[k] != b[k] {
			changed = append(changed, k)
			changes[k] = [2]string{short(a[k]), short(b[k])}
		}
	}
	slices.Sort(changed)
	return changed, changes
}

// DeleteTarget removes a target from the inventory, ends its live sessions, and revokes its open grants.
// The row itself stays, marked as deleted, because requests, sessions, and command logs refer to it.
// Removing it would let an administrator erase the record of what they did on that host.
func (s *Service) DeleteTarget(ctx context.Context, actor *auth.User, clientIP, id string) error {
	existing, err := s.GetTarget(ctx, id)
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx) // finish and log this even if the caller hangs up
	// Mark it first, so that nobody can connect while the open sessions are being ended.
	revoked, err := s.markTargetDeleted(ctx, existing)
	if err != nil {
		return fmt.Errorf("delete target: %w", err)
	}
	killed := 0
	if rows, qErr := s.db.QueryContext(ctx, `SELECT id FROM pam_sessions WHERE target_id = ? AND status = 'active'`, id); qErr == nil {
		var activeIDs []string
		for rows.Next() {
			var sid string
			if rows.Scan(&sid) == nil {
				activeIDs = append(activeIDs, sid)
			}
		}
		rows.Close()
		const termMsg = "Target deleted from Sliprail inventory"
		for _, sid := range activeIDs {
			if s.terminator != nil && s.terminator.KillSession(sid, actorEmail(actor), termMsg, false) {
				killed++
			}
			if s.certRevokeHook != nil {
				s.certRevokeHook(ctx, actor, clientIP, sid, "", "Auto-revoked on target deletion: "+existing.Name)
			}
		}
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "target.deleted",
			Outcome:    "success",
			ActorID:    actorID(actor),
			ActorEmail: actorEmail(actor),
			ActorRole:  actorRole(actor),
			TargetID:   existing.ID,
			TargetName: existing.Name,
			ClientIP:   clientIP,
			Details: map[string]any{
				"sessions_killed": killed,
				"grants_revoked":  revoked,
			},
		})
	}
	return nil
}

func (s *Service) markTargetDeleted(ctx context.Context, t Target) (revoked int64, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := store.FormatTime(s.nowUTC())
	// Release the name and the credential so both can be used again.
	res, err := tx.ExecContext(ctx, `
		UPDATE targets SET deleted_at = ?, updated_at = ?, enabled = 0, credential_id = NULL, name = ?
		WHERE id = ? AND deleted_at = ''`,
		nowStr, nowStr, fmt.Sprintf("%s (deleted %.8s)", t.Name, t.ID), t.ID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, errors.Join(ErrTargetNotFound, err)
	}
	res, err = tx.ExecContext(ctx, `
		UPDATE access_requests SET status = 'revoked', revoked_at = ?, review_note = 'Target deleted'
		WHERE target_id = ? AND status = 'approved'`, nowStr, t.ID)
	if err != nil {
		return 0, err
	}
	if revoked, err = res.RowsAffected(); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE access_requests SET status = 'cancelled', review_note = 'Target deleted'
		WHERE target_id = ? AND status = 'pending'`, t.ID); err != nil {
		return 0, err
	}
	return revoked, tx.Commit()
}

// SetTargetEnabled toggles target availability (maintenance mode). When disabling a target with
// killActiveSessions=true, any live brokered sessions against that target are terminated immediately
// and their ephemeral OpenSSH User CA certificates are revoked into the KRL.
func (s *Service) SetTargetEnabled(ctx context.Context, actor *auth.User, clientIP, id string, enabled, killActiveSessions bool, reason string) (Target, int, error) {
	if actor == nil || actor.Role != auth.RoleAdmin {
		return Target{}, 0, ErrForbidden
	}
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) > 500 {
		return Target{}, 0, errors.New("maintenance reason cannot exceed 500 characters")
	}
	existing, err := s.GetTarget(ctx, id)
	if err != nil {
		return Target{}, 0, err
	}
	now := changeTime(existing.UpdatedAt, s.nowUTC())
	if _, err := s.db.ExecContext(ctx, `UPDATE targets SET enabled = ?, updated_at = ? WHERE id = ?`, boolToInt(enabled), now, id); err != nil {
		return Target{}, 0, fmt.Errorf("update target enabled state: %w", err)
	}
	existing.Enabled = enabled
	existing.UpdatedAt = now

	killed := 0
	if !enabled && killActiveSessions {
		rows, qErr := s.db.QueryContext(ctx, `SELECT id FROM pam_sessions WHERE target_id = ? AND status = 'active'`, id)
		if qErr == nil {
			var activeIDs []string
			for rows.Next() {
				var sid string
				if rows.Scan(&sid) == nil {
					activeIDs = append(activeIDs, sid)
				}
			}
			rows.Close()

			termMsg := "Target placed into maintenance mode"
			if reason != "" {
				termMsg += ": " + reason
			}
			for _, sid := range activeIDs {
				liveKilled := false
				if s.terminator != nil {
					liveKilled = s.terminator.KillSession(sid, actor.Email, termMsg, false)
				}
				if s.certRevokeHook != nil {
					s.certRevokeHook(ctx, actor, clientIP, sid, "", "Auto-revoked on target maintenance: "+termMsg)
				}
				res, uErr := s.db.ExecContext(ctx, `
					UPDATE pam_sessions
					SET status = 'killed', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
						terminated_by = ?, termination_reason = ?
					WHERE id = ? AND status = 'active'`,
					now, actor.Email, termMsg, sid,
				)
				var dbRows int64
				if uErr == nil {
					dbRows, _ = res.RowsAffected()
				}
				if liveKilled || dbRows > 0 {
					killed++
				}
			}
		}
	}

	if s.audit != nil {
		action := "target.maintenance_disabled"
		severity := "info"
		if !enabled {
			action = "target.maintenance_enabled"
			severity = "medium"
		}
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     action,
			Outcome:    "success",
			Severity:   severity,
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			TargetID:   existing.ID,
			TargetName: existing.Name,
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"enabled":         enabled,
				"sessions_killed": killed,
			},
		})
	}
	return existing, killed, nil
}

// GetTarget loads a single target by ID.
func (s *Service) GetTarget(ctx context.Context, id string) (Target, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, protocol, hostname, port, description, environment, eam_tier,
			network_path, blaktail_node, blaktail_tags, host_key_fingerprint, COALESCE(credential_id, ''),
			use_ssh_ca, ssh_cert_principal, allowed_days, window_start, window_end, window_timezone, allowed_cidrs, allowed_principals, approvers,
			max_duration_minutes, idle_timeout_minutes, require_approval, approvals_required, allow_break_glass,
			require_ticket, exclusive_session, tags, metadata_json, enabled, created_at, updated_at
		FROM targets WHERE id = ? AND deleted_at = ''`, id)
	t, err := scanTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, ErrTargetNotFound
	}
	return t, err
}

// ListTargets lists all registered targets ordered by EAM tier and name.
func (s *Service) ListTargets(ctx context.Context) ([]Target, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, protocol, hostname, port, description, environment, eam_tier,
			network_path, blaktail_node, blaktail_tags, host_key_fingerprint, COALESCE(credential_id, ''),
			use_ssh_ca, ssh_cert_principal, allowed_days, window_start, window_end, window_timezone, allowed_cidrs, allowed_principals, approvers,
			max_duration_minutes, idle_timeout_minutes, require_approval, approvals_required, allow_break_glass,
			require_ticket, exclusive_session, tags, metadata_json, enabled, created_at, updated_at
		FROM targets WHERE deleted_at = '' ORDER BY eam_tier ASC, name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	defer rows.Close()

	out := make([]Target, 0)
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func scanTarget(scanner interface{ Scan(...any) error }) (Target, error) {
	var (
		t                                                           Target
		proto, env, netPath                                         string
		btTagsJSON, tagsJSON, metadataJSON                          string
		useSSHCA, reqApp, allowBG, reqTicket, exclusiveSes, enabled int
	)
	if err := scanner.Scan(
		&t.ID, &t.Name, &proto, &t.Hostname, &t.Port, &t.Description, &env, &t.EAMTier,
		&netPath, &t.BlakTailNode, &btTagsJSON, &t.HostKeyFingerprint, &t.CredentialID,
		&useSSHCA, &t.SSHCertPrincipal, &t.AllowedDays, &t.WindowStart, &t.WindowEnd, &t.WindowTimezone, &t.AllowedCIDRs, &t.AllowedPrincipals, &t.Approvers,
		&t.MaxDurationMinutes, &t.IdleTimeoutMinutes, &reqApp, &t.ApprovalsRequired, &allowBG,
		&reqTicket, &exclusiveSes, &tagsJSON, &metadataJSON, &enabled, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return Target{}, err
	}
	t.Protocol = Protocol(proto)
	t.Environment = Environment(env)
	t.NetworkPath = NetworkPath(netPath)
	t.UseSSHCA = useSSHCA == 1
	t.RequireApproval = reqApp == 1
	if t.ApprovalsRequired < 1 {
		t.ApprovalsRequired = 1
	}
	t.AllowBreakGlass = allowBG == 1
	t.RequireTicket = reqTicket == 1
	t.ExclusiveSession = exclusiveSes == 1
	t.Enabled = enabled == 1
	_ = json.Unmarshal([]byte(btTagsJSON), &t.BlakTailTags)
	_ = json.Unmarshal([]byte(tagsJSON), &t.Tags)
	_ = json.Unmarshal([]byte(metadataJSON), &t.Metadata)
	return t, nil
}

func normaliseTargetInput(in TargetInput, isCreate bool) (Target, error) {
	name := strings.TrimSpace(in.Name)
	hostname := strings.TrimSpace(in.Hostname)
	if name == "" {
		return Target{}, errors.New("target name is required")
	}
	if len(name) > 128 || containsControlRune(name) {
		return Target{}, errors.New("target name must be <= 128 characters and contain no control characters")
	}
	if hostname == "" {
		return Target{}, errors.New("hostname is required")
	}
	if !isValidTargetHostname(hostname) {
		return Target{}, fmt.Errorf("invalid target hostname %q (must be a valid DNS hostname or IP address)", hostname)
	}
	switch in.Protocol {
	case ProtocolSSH, ProtocolRDP, ProtocolKubernetes, ProtocolCloudCLI:
	default:
		return Target{}, fmt.Errorf("unsupported protocol %q", in.Protocol)
	}

	port := in.Port
	if port == 0 {
		switch in.Protocol {
		case ProtocolSSH:
			port = 22
		case ProtocolRDP:
			port = 3389
		case ProtocolKubernetes:
			port = 6443
		case ProtocolCloudCLI:
			port = 443
		}
	}
	if port < 1 || port > 65535 {
		return Target{}, fmt.Errorf("port %d out of range", port)
	}

	env := in.Environment
	if env == "" {
		env = EnvProduction
	}
	switch env {
	case EnvProduction, EnvStaging, EnvDevelopment:
	default:
		return Target{}, fmt.Errorf("unsupported environment %q", env)
	}

	if in.EAMTier < 0 || in.EAMTier > 2 {
		return Target{}, errors.New("eam_tier must be 0, 1, or 2")
	}

	netPath := in.NetworkPath
	if netPath == "" {
		netPath = NetworkPathDirect
	}
	switch netPath {
	case NetworkPathDirect, NetworkPathBlakTail:
	default:
		return Target{}, fmt.Errorf("unsupported network_path %q", netPath)
	}

	maxDur := in.MaxDurationMinutes
	if maxDur <= 0 {
		if in.EAMTier == 0 {
			maxDur = 30
		} else {
			maxDur = 60
		}
	}
	if maxDur > 480 {
		return Target{}, errors.New("access can last 480 minutes (8 hours) at most")
	}
	if in.EAMTier == 0 && maxDur > 120 {
		return Target{}, errors.New("access to a Tier 0 target can last 120 minutes at most")
	}

	idleOverride := 0
	if in.IdleTimeoutMinutes != nil {
		idleOverride = *in.IdleTimeoutMinutes
	}
	if idleOverride < 0 || idleOverride > 60 {
		return Target{}, errors.New("idle_timeout_minutes must be between 0 (inherit global) and 60 minutes")
	}

	reqApproval := true
	if in.RequireApproval != nil {
		reqApproval = *in.RequireApproval
	}
	if in.EAMTier == 0 {
		// Essential Eight and Tier 0 guardrail: control-plane targets always require approval.
		reqApproval = true
	}

	approvalsRequired := in.ApprovalsRequired
	if approvalsRequired == 0 {
		approvalsRequired = 1
	}
	if approvalsRequired < 1 || approvalsRequired > 2 {
		return Target{}, errors.New("approvals_required must be 1 or 2")
	}
	if !reqApproval {
		approvalsRequired = 1
	}

	allowBreakGlass := true
	if in.AllowBreakGlass != nil {
		allowBreakGlass = *in.AllowBreakGlass
	}

	reqTicket := in.EAMTier == 0 && env == EnvProduction
	if in.RequireTicket != nil {
		reqTicket = *in.RequireTicket
	}
	exclusiveSession := false
	if in.ExclusiveSession != nil {
		exclusiveSession = *in.ExclusiveSession
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if !isCreate {
		enabled = true
	}

	useSSHCA := false
	if in.UseSSHCA != nil {
		useSSHCA = *in.UseSSHCA
	}
	sshCertPrincipal := strings.TrimSpace(in.SSHCertPrincipal)
	if useSSHCA {
		if in.Protocol != ProtocolSSH {
			return Target{}, errors.New("use_ssh_ca is only supported for ssh targets")
		}
		if sshCertPrincipal == "" {
			return Target{}, errors.New("ssh_cert_principal is required when use_ssh_ca is enabled")
		}
		if !isValidTargetSSHPrincipal(sshCertPrincipal) {
			return Target{}, fmt.Errorf("invalid ssh_cert_principal %q (expected 1..64 chars matching [A-Za-z0-9][A-Za-z0-9._-])", sshCertPrincipal)
		}
	}

	hostKeyFP := strings.TrimSpace(in.HostKeyFingerprint)
	if hostKeyFP != "" && !isValidHostKeyFingerprint(hostKeyFP) {
		return Target{}, fmt.Errorf("invalid host_key_fingerprint %q (expected OpenSSH SHA256:<digest> format)", hostKeyFP)
	}

	tags, tagErr := normaliseTargetTags(in.Tags)
	if tagErr != nil {
		return Target{}, tagErr
	}
	blakTailTags, btTagErr := normaliseTargetTags(in.BlakTailTags)
	if btTagErr != nil {
		return Target{}, btTagErr
	}
	metadata, metaErr := normaliseTargetMetadata(in.Metadata)
	if metaErr != nil {
		return Target{}, metaErr
	}
	description := strings.TrimSpace(in.Description)
	if len([]rune(description)) > 1000 || containsForbiddenDescControl(description) {
		return Target{}, errors.New("target description cannot exceed 1000 characters or contain NUL/ESC control characters")
	}
	blakTailNode := strings.TrimSpace(in.BlakTailNode)
	if len(blakTailNode) > 255 || containsControlRune(blakTailNode) {
		return Target{}, errors.New("blaktail_node cannot exceed 255 characters or contain control characters")
	}

	allowedDays, winStart, winEnd, winTZ, winErr := NormaliseAccessWindow(in.AllowedDays, in.WindowStart, in.WindowEnd, in.WindowTimezone)
	if winErr != nil {
		return Target{}, winErr
	}
	allowedCIDRs, cidrErr := NormaliseAllowedCIDRs(in.AllowedCIDRs)
	if cidrErr != nil {
		return Target{}, cidrErr
	}
	allowedPrincipals, prinErr := NormaliseAllowedPrincipals(in.AllowedPrincipals)
	if prinErr != nil {
		return Target{}, prinErr
	}

	approvers := ""
	if in.Approvers != nil {
		var err error
		if approvers, err = NormaliseApprovers(*in.Approvers); err != nil {
			return Target{}, err
		}
	}
	if err := approversNeeded(approvers, approvalsRequired); err != nil {
		return Target{}, err
	}

	return Target{
		Name:               name,
		Protocol:           in.Protocol,
		Hostname:           hostname,
		Port:               port,
		Description:        description,
		Environment:        env,
		EAMTier:            in.EAMTier,
		NetworkPath:        netPath,
		BlakTailNode:       blakTailNode,
		BlakTailTags:       blakTailTags,
		HostKeyFingerprint: hostKeyFP,
		CredentialID:       strings.TrimSpace(in.CredentialID),
		UseSSHCA:           useSSHCA,
		SSHCertPrincipal:   sshCertPrincipal,
		AllowedDays:        allowedDays,
		WindowStart:        winStart,
		WindowEnd:          winEnd,
		WindowTimezone:     winTZ,
		AllowedCIDRs:       allowedCIDRs,
		AllowedPrincipals:  allowedPrincipals,
		Approvers:          approvers,
		MaxDurationMinutes: maxDur,
		IdleTimeoutMinutes: idleOverride,
		RequireApproval:    reqApproval,
		ApprovalsRequired:  approvalsRequired,
		AllowBreakGlass:    allowBreakGlass,
		RequireTicket:      reqTicket,
		ExclusiveSession:   exclusiveSession,
		Tags:               tags,
		Metadata:           metadata,
		Enabled:            enabled,
	}, nil
}

var (
	targetSSHPrincipalRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostKeyFingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{16,128}$`)
)

func containsControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isValidTargetHostname(host string) bool {
	if len(host) == 0 || len(host) > 255 || containsControlRune(host) {
		return false
	}
	if strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t/\\?#@") || strings.Contains(host, "://") {
		return false
	}
	// Accept literal IPv4 or IPv6 addresses (unbracketed IPv4/IPv6, or strictly bracketed IPv6).
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		if !strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]") {
			return false
		}
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		return ip != nil && ip.To4() == nil
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.Contains(host, ":") {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func isValidTargetSSHPrincipal(p string) bool {
	return targetSSHPrincipalRe.MatchString(p)
}

func isValidHostKeyFingerprint(fp string) bool {
	return hostKeyFingerprintRe.MatchString(fp)
}

func normaliseTargetTags(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		t := strings.TrimSpace(item)
		if t == "" {
			continue
		}
		if len(t) > 64 || containsControlRune(t) {
			return nil, fmt.Errorf("invalid target tag %q (must be <= 64 characters without control characters)", t)
		}
		key := strings.ToLower(t)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
		if len(out) > 32 {
			return nil, errors.New("targets cannot have more than 32 tags")
		}
	}
	return out, nil
}

func containsForbiddenDescControl(s string) bool {
	for _, r := range s {
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return true
		}
	}
	return false
}

// MetadataCACertificate is the metadata key holding a Kubernetes cluster's CA certificate, in the
// same base64 PEM form as certificate-authority-data in a kubeconfig.
const MetadataCACertificate = "ca_certificate"

const maxCACertificateLen = 32 * 1024

func validateCACertificate(encoded string) error {
	pemBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(encoded) > maxCACertificateLen {
		return errors.New("ca_certificate must be base64, as in a kubeconfig's certificate-authority-data")
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pemBytes) {
		return errors.New("ca_certificate does not contain a PEM certificate")
	}
	return nil
}

func normaliseTargetMetadata(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > 32 {
		return nil, errors.New("targets cannot have more than 32 metadata entries")
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		ck := strings.TrimSpace(k)
		cv := strings.TrimSpace(v)
		if ck == "" || len(ck) > 64 || containsControlRune(ck) {
			return nil, fmt.Errorf("invalid target metadata key %q", k)
		}
		if ck == MetadataCACertificate && cv != "" {
			if err := validateCACertificate(cv); err != nil {
				return nil, err
			}
			out[ck] = cv
			continue
		}
		if len(cv) > 256 || containsControlRune(cv) {
			return nil, fmt.Errorf("invalid target metadata value for key %q", ck)
		}
		if ck == MetadataFileTransfer {
			f, err := parseFileTransfer(cv)
			if err != nil {
				return nil, err
			}
			cv = string(f)
		}
		out[ck] = cv
	}
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func actorID(u *auth.User) string {
	if u == nil {
		return ""
	}
	return u.ID
}

func actorEmail(u *auth.User) string {
	if u == nil {
		return "system"
	}
	return u.Email
}

func actorRole(u *auth.User) string {
	if u == nil {
		return "system"
	}
	return string(u.Role)
}

// targetNotSaved explains the one thing that the database alone can know: that the chosen credential is not there, or not any more.
func targetNotSaved(what string, err error) error {
	if strings.Contains(err.Error(), "FOREIGN KEY constraint failed") {
		return errors.New("the credential of this target does not exist. Choose another one")
	}
	return fmt.Errorf("%s target: %w", what, err)
}
