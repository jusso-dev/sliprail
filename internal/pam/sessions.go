package pam

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
)

// SessionStatus models the lifecycle of a brokered privileged session.
type SessionStatus string

const (
	SessionActive  SessionStatus = "active"
	SessionEnded   SessionStatus = "ended"
	SessionKilled  SessionStatus = "killed"
	SessionExpired SessionStatus = "expired"
	SessionFailed  SessionStatus = "failed"
)

// ReasonTimeEnded is why a session ends when nobody ended it. People see it, and the audit log keeps it.
const ReasonTimeEnded = "The approved time ended"

// PlainDuration writes a duration as people say it, such as "15 minutes".
func PlainDuration(d time.Duration) string {
	if d < time.Minute || d%time.Minute != 0 {
		return d.String()
	}
	if d == time.Minute {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", int(d.Minutes()))
}

// PAMSession records metadata, recording integrity, and termination details for one session.
type PAMSession struct {
	ID                  string        `json:"id"`
	GrantID             string        `json:"grant_id"`
	TargetID            string        `json:"target_id"`
	TargetName          string        `json:"target_name"`
	Protocol            Protocol      `json:"protocol"`
	UserID              string        `json:"user_id"`
	UserEmail           string        `json:"user_email"`
	ClientIP            string        `json:"client_ip,omitempty"`
	Status              SessionStatus `json:"status"`
	HostKeyFingerprint  string        `json:"host_key_fingerprint,omitempty"`
	RecordingPath       string        `json:"-"`
	RecordingKey        string        `json:"-"` // sealed with the vault key, or empty if the recording is not encrypted
	HasRecording        bool          `json:"has_recording"`
	RecordingSHA256     string        `json:"recording_sha256,omitempty"`
	RecordingBytes      int64         `json:"recording_bytes"`
	CommandCount        int           `json:"command_count"`
	FlaggedCommandCount int           `json:"flagged_command_count"`
	StartedAt           string        `json:"started_at"`
	EndedAt             string        `json:"ended_at,omitempty"`
	ExpiresAt           string        `json:"expires_at"`
	TerminatedBy        string        `json:"terminated_by,omitempty"`
	TerminationReason   string        `json:"termination_reason,omitempty"`
	Reason              string        `json:"reason,omitempty"`     // why the person asked for access
	TicketRef           string        `json:"ticket_ref,omitempty"` // and the ticket for it
}

// sessionColumns are what scanSession reads.
const sessionColumns = `id, grant_id, target_id, target_name, protocol, user_id, user_email,
			client_ip, status, host_key_fingerprint, recording_path, recording_sha256,
			recording_bytes, command_count, flagged_command_count, started_at, ended_at, expires_at,
			terminated_by, termination_reason, recording_key,
			COALESCE((SELECT r.reason FROM access_requests r WHERE r.id = pam_sessions.grant_id), ''),
			COALESCE((SELECT r.ticket_ref FROM access_requests r WHERE r.id = pam_sessions.grant_id), '')`

// SessionCommand represents a single audited shell command executed inside a session.
type SessionCommand struct {
	ID             int64   `json:"id"`
	SessionID      string  `json:"session_id"`
	Seq            int     `json:"seq"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	Command        string  `json:"command"`
	Redacted       bool    `json:"redacted"`
	Flagged        bool    `json:"flagged"`
	FlagReason     string  `json:"flag_reason,omitempty"`
	RecordedAt     string  `json:"recorded_at"`
}

// CommandSearchResult joins an audited command with its parent session for cross-session forensics.
type CommandSearchResult struct {
	ID             int64   `json:"id"`
	SessionID      string  `json:"session_id"`
	TargetName     string  `json:"target_name"`
	UserEmail      string  `json:"user_email"`
	Seq            int     `json:"seq"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	Command        string  `json:"command"`
	Redacted       bool    `json:"redacted"`
	Flagged        bool    `json:"flagged"`
	FlagReason     string  `json:"flag_reason,omitempty"`
	RecordedAt     string  `json:"recorded_at"`
	HasRecording   bool    `json:"has_recording"`
}

// SessionNote records an immutable auditor or approver review annotation attached to a session.
type SessionNote struct {
	ID          string `json:"id"`
	SessionID   string `json:"session_id"`
	AuthorID    string `json:"author_id"`
	AuthorEmail string `json:"author_email"`
	AuthorRole  string `json:"author_role"`
	Note        string `json:"note"`
	CreatedAt   string `json:"created_at"`
}

// CreateSession inserts a new PAM session row.
func (s *Service) CreateSession(ctx context.Context, ses PAMSession) (PAMSession, error) {
	if ses.StartedAt == "" {
		ses.StartedAt = store.FormatTime(s.nowUTC())
	}
	if ses.Status == "" {
		ses.Status = SessionActive
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pam_sessions (
			id, grant_id, target_id, target_name, protocol, user_id, user_email,
			client_ip, status, host_key_fingerprint, recording_path, recording_sha256,
			recording_bytes, command_count, started_at, ended_at, expires_at,
			terminated_by, termination_reason, recording_key
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ses.ID, ses.GrantID, ses.TargetID, ses.TargetName, string(ses.Protocol), ses.UserID, ses.UserEmail,
		ses.ClientIP, string(ses.Status), ses.HostKeyFingerprint, ses.RecordingPath, ses.RecordingSHA256,
		ses.RecordingBytes, ses.CommandCount, ses.StartedAt, ses.EndedAt, ses.ExpiresAt,
		ses.TerminatedBy, ses.TerminationReason, ses.RecordingKey,
	)
	if err != nil {
		return PAMSession{}, fmt.Errorf("insert pam session: %w", err)
	}
	ses.HasRecording = ses.RecordingPath != ""
	return ses, nil
}

// UpdateSessionHostKey stores the verified SSH server host key fingerprint for an active session.
func (s *Service) UpdateSessionHostKey(ctx context.Context, sessionID, fingerprint string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE pam_sessions SET host_key_fingerprint = ? WHERE id = ?`,
		fingerprint, sessionID,
	)
	return err
}

// FinalizeSession updates a completed, killed, expired, or failed session with its recording digest and counts.
func (s *Service) FinalizeSession(ctx context.Context, sessionID string, status SessionStatus, recordingPath, recordingSHA256 string, recordingBytes int64, commandCount int, terminatedBy, reason string) error {
	nowStr := store.FormatTime(s.nowUTC())
	save := func(ctx context.Context) error {
		_, err := s.db.ExecContext(ctx, `
			UPDATE pam_sessions
			SET status = ?, recording_path = ?, recording_sha256 = ?, recording_bytes = ?,
				command_count = ?, ended_at = ?, terminated_by = ?, termination_reason = ?
			WHERE id = ?`,
			string(status), recordingPath, recordingSHA256, recordingBytes,
			commandCount, nowStr, terminatedBy, reason, sessionID,
		)
		return err
	}
	if err := save(ctx); err != nil {
		if store.CannotWrite(err) { // the session is over all the same, so it must not stay open in the lists
			s.unsavedMu.Lock()
			s.unsaved = append(s.unsaved, save)
			s.unsavedMu.Unlock()
		}
		return fmt.Errorf("finalise pam session: %w", err)
	}
	return nil
}

// notSaved says what was done although it could not be saved.
func notSaved(done string, err error) error {
	if store.DiskFull(err) {
		return errors.New(store.DiskFullMessage + " " + done)
	}
	return fmt.Errorf("this could not be saved: %w. %s", err, done)
}

// SaveEndedSessions saves the ends of sessions that could not be saved when they ended, for example because the disk was full.
func (s *Service) SaveEndedSessions(ctx context.Context) {
	ctx = context.WithoutCancel(ctx) // someone who closes the page that asked for it must not cost the end of a session
	s.unsavedMu.Lock()
	defer s.unsavedMu.Unlock()
	for len(s.unsaved) > 0 {
		if err := s.unsaved[0](ctx); store.CannotWrite(err) {
			return
		} else if err != nil {
			log.Printf("the end of a session could not be saved: %v", err)
		}
		s.unsaved = s.unsaved[1:]
	}
}

// RecordCommand saves a command of a session together with the audit events about it. It saves all of them or none, so that the list of
// commands and the audit log cannot differ. A command that could not be saved must not run.
func (s *Service) RecordCommand(ctx context.Context, sessionID string, seq int, elapsedSec float64, cmd string, redacted bool, flagged bool, flagReason string, events ...audit.Entry) error {
	cmd = PrintableCommand(cmd)
	nowStr := store.FormatTime(s.nowUTC())
	return audit.Change(ctx, s.db, s.audit, func(tx *sql.Tx) ([]audit.Entry, error) {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO session_commands (session_id, seq, elapsed_seconds, command, redacted, flagged, flag_reason, recorded_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sessionID, seq, elapsedSec, cmd, boolToInt(redacted), boolToInt(flagged), flagReason, nowStr,
		); err != nil {
			return nil, fmt.Errorf("insert session command: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE pam_sessions SET command_count = command_count + 1, flagged_command_count = flagged_command_count + ? WHERE id = ?`,
			boolToInt(flagged), sessionID); err != nil {
			return nil, fmt.Errorf("count session command: %w", err)
		}
		return events, nil
	})
}

// GetSession retrieves a single PAM session by ID.
func (s *Service) GetSession(ctx context.Context, id string) (PAMSession, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+sessionColumns+`
		FROM pam_sessions WHERE id = ?`, id)
	ses, err := scanSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PAMSession{}, ErrSessionNotFound
	}
	return ses, err
}

// ListSessions returns up to 200 recent sessions filtered by viewer RBAC and optional status.
func (s *Service) ListSessions(ctx context.Context, viewer *auth.User, statusFilter string) ([]PAMSession, error) {
	return s.ListSessionsWithLimit(ctx, viewer, statusFilter, 200)
}

// ListSessionsWithLimit returns sessions filtered by viewer RBAC and optional status.
// Passing limit <= 0 returns all matching rows (used by compliance evaluation and analytics
// so records beyond row 200 are never silently truncated).
func (s *Service) ListSessionsWithLimit(ctx context.Context, viewer *auth.User, statusFilter string, limit int) ([]PAMSession, error) {
	return s.FindSessions(ctx, viewer, SessionFilter{Status: statusFilter, Limit: limit})
}

// SessionFilter selects sessions. The zero value selects every session, newest first.
type SessionFilter struct {
	Status      string
	Protocol    string
	AlertsOnly  bool      // only sessions in which a command raised an alert
	Search      string    // part of the target, the person, a reason, the ticket, or the session ID
	User        string    // part of the person's email address
	Since       time.Time // only sessions started at or after this time
	Before      string    // only sessions older than the one with this ID
	Limit       int
	ActiveFirst bool // so that a limit can never hide a session that is still open
	NoReasons   bool // for a caller who may see sessions, but not why someone asked for access
}

// FindSessions lists the sessions that viewer may see and that match the filter.
func (s *Service) FindSessions(ctx context.Context, viewer *auth.User, f SessionFilter) ([]PAMSession, error) {
	var clauses []string
	var args []any

	if viewer != nil && viewer.Role == auth.RoleOperator {
		clauses = append(clauses, "user_id = ?")
		args = append(args, viewer.ID)
	}
	if status := strings.TrimSpace(f.Status); status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, status)
	}
	if !f.Since.IsZero() {
		clauses = append(clauses, "started_at >= ?")
		args = append(args, store.FormatTime(f.Since))
	}
	if f.Protocol != "" {
		clauses = append(clauses, "protocol = ?")
		args = append(args, f.Protocol)
	}
	if f.AlertsOnly {
		clauses = append(clauses, "flagged_command_count > 0")
	}
	if f.User != "" {
		clauses = append(clauses, `user_email LIKE ? ESCAPE '\'`)
		args = append(args, contains(f.User))
	}
	if search := strings.TrimSpace(f.Search); search != "" {
		columns := []string{"target_name", "user_email", "termination_reason", "terminated_by"}
		if !f.NoReasons {
			columns = append(columns, "(SELECT r.reason || ' ' || r.ticket_ref FROM access_requests r WHERE r.id = pam_sessions.grant_id)")
		}
		clause, values := matches(search, "id", columns...)
		clauses, args = append(clauses, clause), append(args, values...)
	}
	if f.Before != "" {
		clauses = append(clauses, "(started_at, id) < (SELECT started_at, id FROM pam_sessions WHERE id = ?)")
		args = append(args, f.Before)
	}

	query := `
		SELECT ` + sessionColumns + `
		FROM pam_sessions`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY "
	if f.ActiveFirst {
		query += "(status = 'active') DESC, "
	}
	query += "started_at DESC, id DESC"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list pam sessions: %w", err)
	}
	defer rows.Close()

	out := make([]PAMSession, 0)
	for rows.Next() {
		ses, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		if f.NoReasons {
			ses.Reason, ses.TicketRef = "", ""
		}
		out = append(out, ses)
	}
	return out, rows.Err()
}

// DashboardSummaryCounts holds exact SQL-aggregated KPI counters across the full history
// (without the 200-row cap applied to paginated list views).
type DashboardSummaryCounts struct {
	PendingRequests      int
	ActiveGrants         int
	UnreviewedBreakGlass int
	TotalSessions        int
	ActiveSessions       int
	RecordedSessions     int
}

// DashboardCounts computes exact request and session summary counts directly in SQL
// in O(1) memory, scoped by viewer RBAC.
func (s *Service) DashboardCounts(ctx context.Context, viewer *auth.User) (DashboardSummaryCounts, error) {
	var out DashboardSummaryCounts

	reqQuery := `
		SELECT
			COALESCE(SUM(CASE WHEN r.status = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN r.status = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN r.is_break_glass = 1 AND r.break_glass_reviewed_at = '' THEN 1 ELSE 0 END), 0)
		FROM access_requests r
		JOIN targets t ON t.id = r.target_id`
	reqArgs := []any{string(RequestPending), string(RequestApproved)}
	if viewer != nil && viewer.Role == auth.RoleOperator {
		reqQuery += " WHERE r.requester_id = ?"
		reqArgs = append(reqArgs, viewer.ID)
	}
	if err := s.db.QueryRowContext(ctx, reqQuery, reqArgs...).Scan(
		&out.PendingRequests,
		&out.ActiveGrants,
		&out.UnreviewedBreakGlass,
	); err != nil {
		return DashboardSummaryCounts{}, fmt.Errorf("aggregate request dashboard counts: %w", err)
	}
	if viewer.CanApprove() && out.PendingRequests > 0 { // only those that are waiting for this person
		pending, err := s.FindRequests(ctx, viewer, RequestFilter{Status: string(RequestPending), WithApprovals: true})
		if err != nil {
			return DashboardSummaryCounts{}, err
		}
		out.PendingRequests = 0
		for _, r := range pending {
			if r.CanDecide {
				out.PendingRequests++
			}
		}
	}

	sesQuery := `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN recording_path != '' THEN 1 ELSE 0 END), 0)
		FROM pam_sessions`
	sesArgs := []any{string(SessionActive)}
	if viewer != nil && viewer.Role == auth.RoleOperator {
		sesQuery += " WHERE user_id = ?"
		sesArgs = append(sesArgs, viewer.ID)
	}
	if err := s.db.QueryRowContext(ctx, sesQuery, sesArgs...).Scan(
		&out.TotalSessions,
		&out.ActiveSessions,
		&out.RecordedSessions,
	); err != nil {
		return DashboardSummaryCounts{}, fmt.Errorf("aggregate session dashboard counts: %w", err)
	}

	return out, nil
}

// ForEachClosedRecordedSession calls fn for every closed session that has a recording, from new to old. It reads
// them in pages, and holds no database connection while fn runs, because reading a recording can take a while and
// there is only one connection.
func (s *Service) ForEachClosedRecordedSession(ctx context.Context, fn func(PAMSession) error) error {
	const page = 200
	var last PAMSession
	for {
		sessions, err := s.closedRecordedSessions(ctx, last, page)
		if err != nil {
			return err
		}
		for _, ses := range sessions {
			if err := cmp.Or(ctx.Err(), fn(ses)); err != nil {
				return err
			}
		}
		if len(sessions) < page {
			return nil
		}
		last = sessions[page-1]
	}
}

// closedRecordedSessions returns the next sessions after the given one, which is empty for the first page.
func (s *Service) closedRecordedSessions(ctx context.Context, after PAMSession, limit int) ([]PAMSession, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+sessionColumns+`
		FROM pam_sessions
		WHERE status != ? AND recording_sha256 != '' AND (? = '' OR (started_at, id) < (?, ?))
		ORDER BY started_at DESC, id DESC LIMIT ?`, string(SessionActive), after.ID, after.StartedAt, after.ID, limit)
	if err != nil {
		return nil, fmt.Errorf("list recorded sessions: %w", err)
	}
	defer rows.Close()
	var out []PAMSession
	for rows.Next() {
		ses, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ses)
	}
	return out, rows.Err()
}

// ListSessionCommands returns audited commands for a session ordered by sequence.
func (s *Service) ListSessionCommands(ctx context.Context, sessionID string) ([]SessionCommand, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, session_id, seq, elapsed_seconds, command, redacted, flagged, flag_reason, recorded_at
		FROM session_commands WHERE session_id = ? ORDER BY seq ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session commands: %w", err)
	}
	defer rows.Close()

	out := make([]SessionCommand, 0)
	for rows.Next() {
		var c SessionCommand
		var red, flg int
		if err := rows.Scan(&c.ID, &c.SessionID, &c.Seq, &c.ElapsedSeconds, &c.Command, &red, &flg, &c.FlagReason, &c.RecordedAt); err != nil {
			return nil, err
		}
		c.Redacted = red == 1
		c.Flagged = flg == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// NoteHash is what the audit log has of a note, so that nobody can change it unnoticed.
func NoteHash(note string) string {
	sum := sha256.Sum256([]byte(note))
	return hex.EncodeToString(sum[:])
}

// AddSessionNote attaches an immutable auditor/approver forensic review note to a recorded session.
func (s *Service) AddSessionNote(ctx context.Context, actor *auth.User, clientIP, sessionID, rawNote string) (SessionNote, error) {
	if actor == nil || !actor.HasAnyRole(auth.RoleApprover, auth.RoleAuditor, auth.RoleAdmin) {
		return SessionNote{}, ErrForbidden
	}
	ses, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return SessionNote{}, err
	}
	noteText := strings.TrimSpace(rawNote)
	noteRunes := len([]rune(noteText))
	if noteRunes < 3 {
		return SessionNote{}, errors.New("session review note must be at least 3 characters")
	}
	if noteRunes > 2000 {
		return SessionNote{}, errors.New("session review note cannot exceed 2000 characters")
	}

	n := SessionNote{
		ID:          uuid.NewString(),
		SessionID:   ses.ID,
		AuthorID:    actor.ID,
		AuthorEmail: actor.Email,
		AuthorRole:  string(actor.Role),
		Note:        noteText,
		CreatedAt:   store.FormatTime(s.nowUTC()),
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO session_notes (id, session_id, author_id, author_email, author_role, note, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.SessionID, n.AuthorID, n.AuthorEmail, n.AuthorRole, n.Note, n.CreatedAt,
	); err != nil {
		return SessionNote{}, fmt.Errorf("insert session note: %w", err)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "session.note_added",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   clientIP,
			Details: map[string]any{
				"note_id":     n.ID,
				"note_length": len(n.Note),
				"note_sha256": NoteHash(n.Note),
			},
		})
	}
	return n, nil
}

// ListSessionNotes returns all immutable forensic review notes for a session in chronological order.
func (s *Service) ListSessionNotes(ctx context.Context, sessionID string) ([]SessionNote, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, session_id, author_id, author_email, author_role, note, created_at
		FROM session_notes
		WHERE session_id = ?
		ORDER BY created_at ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("list session notes: %w", err)
	}
	defer rows.Close()

	out := make([]SessionNote, 0)
	for rows.Next() {
		var n SessionNote
		if err := rows.Scan(&n.ID, &n.SessionID, &n.AuthorID, &n.AuthorEmail, &n.AuthorRole, &n.Note, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// SearchCommands queries audited SSH commands across all recorded sessions for forensic investigations.
func (s *Service) SearchCommands(ctx context.Context, queryText, userFilter string, flaggedOnly bool, limit int) ([]CommandSearchResult, error) {
	if limit <= 0 {
		limit = 100
	}
	var clauses []string
	var args []any

	if q := strings.TrimSpace(queryText); q != "" {
		clause, values := anyContains(q, "c.command", "c.flag_reason", "s.target_name")
		clauses, args = append(clauses, clause), append(args, values...)
	}
	if u := strings.TrimSpace(userFilter); u != "" {
		clauses = append(clauses, `s.user_email LIKE ? ESCAPE '\'`)
		args = append(args, contains(u))
	}
	if flaggedOnly {
		clauses = append(clauses, "c.flagged = 1")
	}

	sqlQuery := `
		SELECT c.id, c.session_id, s.target_name, s.user_email, c.seq, c.elapsed_seconds,
			c.command, c.redacted, c.flagged, c.flag_reason, c.recorded_at, s.recording_path
		FROM session_commands c
		JOIN pam_sessions s ON s.id = c.session_id`
	if len(clauses) > 0 {
		sqlQuery += " WHERE " + strings.Join(clauses, " AND ")
	}
	sqlQuery += fmt.Sprintf(" ORDER BY c.recorded_at DESC, c.id DESC LIMIT %d", limit)

	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("search session commands: %w", err)
	}
	defer rows.Close()

	out := make([]CommandSearchResult, 0)
	for rows.Next() {
		var r CommandSearchResult
		var red, flg int
		var recPath string
		if err := rows.Scan(
			&r.ID, &r.SessionID, &r.TargetName, &r.UserEmail, &r.Seq, &r.ElapsedSeconds,
			&r.Command, &red, &flg, &r.FlagReason, &r.RecordedAt, &recPath,
		); err != nil {
			return nil, err
		}
		r.Redacted = red == 1
		r.Flagged = flg == 1
		r.HasRecording = recPath != ""
		out = append(out, r)
	}
	return out, rows.Err()
}

// KillSession terminates an active session via the live registry and marks it killed in SQLite.
func (s *Service) KillSession(ctx context.Context, actor *auth.User, clientIP, sessionID, reason string) (PAMSession, error) {
	ctx = context.WithoutCancel(ctx) // finish and log this even if the caller hangs up
	if actor == nil || !actor.CanKillSessions() {
		return PAMSession{}, ErrForbidden
	}
	s.SaveEndedSessions(ctx)
	ses, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return PAMSession{}, err
	}
	if ses.Status != SessionActive {
		return PAMSession{}, fmt.Errorf("%w: session is already %s", ErrInvalidState, ses.Status)
	}

	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) > 500 {
		return PAMSession{}, errors.New("kill reason cannot exceed 500 characters")
	}
	if reason == "" {
		reason = "Terminated via active-session kill switch"
	}

	liveKilled := false
	if s.terminator != nil {
		liveKilled = s.terminator.KillSession(ses.ID, actor.Email, reason, false)
	}
	if s.certRevokeHook != nil {
		s.certRevokeHook(ctx, actor, clientIP, ses.ID, "", "Auto-revoked on session kill: "+reason)
	}

	nowStr := store.FormatTime(s.nowUTC())
	updRes, updErr := s.db.ExecContext(ctx, `
		UPDATE pam_sessions
		SET status = 'killed', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
			terminated_by = ?, termination_reason = ?
		WHERE id = ? AND status = 'active'`,
		nowStr, actor.Email, reason, ses.ID,
	)
	if updErr != nil {
		if liveKilled {
			return PAMSession{}, notSaved("The connection was cut.", updErr)
		}
		return PAMSession{}, fmt.Errorf("mark session killed: %w", updErr)
	}
	affected, _ := updRes.RowsAffected()
	if !liveKilled && affected == 0 {
		return PAMSession{}, fmt.Errorf("%w: session is no longer active", ErrInvalidState)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "session.killed",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"session_user": ses.UserEmail,
				"live_killed":  liveKilled,
			},
		})
	}
	return s.GetSession(ctx, ses.ID)
}

// ExpireStaleGrants transitions expired approved grants to 'expired' and kills any expired active sessions.
func (s *Service) ExpireStaleGrants(ctx context.Context) (expiredGrants int, expiredSessions int, err error) {
	s.SaveEndedSessions(ctx) // first, or the log says that a session expired which had ended before
	nowStr := store.FormatTime(s.nowUTC())

	// 1. Find expired approved grants.
	grantRows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.target_id, t.name, r.requester_email
		FROM access_requests r
		JOIN targets t ON t.id = r.target_id
		WHERE r.status = 'approved' AND r.expires_at != '' AND r.expires_at <= ?`, nowStr)
	if err != nil {
		return 0, 0, fmt.Errorf("query expired grants: %w", err)
	}
	type staleGrant struct {
		id, targetID, targetName, requesterEmail string
	}
	var grants []staleGrant
	for grantRows.Next() {
		var g staleGrant
		if scanErr := grantRows.Scan(&g.id, &g.targetID, &g.targetName, &g.requesterEmail); scanErr != nil {
			grantRows.Close()
			return 0, 0, fmt.Errorf("scan expired grant: %w", scanErr)
		}
		grants = append(grants, g)
	}
	if err := grantRows.Err(); err != nil {
		grantRows.Close()
		return 0, 0, fmt.Errorf("iterate expired grants: %w", err)
	}
	grantRows.Close()

	for _, g := range grants {
		res, updErr := s.db.ExecContext(ctx,
			`UPDATE access_requests SET status = 'expired' WHERE id = ? AND status = 'approved'`, g.id)
		if updErr != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			expiredGrants++
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "access.expired",
					Outcome:    "success",
					ActorEmail: "system:reaper",
					ActorRole:  "system",
					TargetID:   g.targetID,
					TargetName: g.targetName,
					GrantID:    g.id,
					Details:    map[string]any{"requester_email": g.requesterEmail},
				})
			}
		}
	}

	// 2. Find expired active sessions.
	sesRows, err := s.db.QueryContext(ctx, `
		SELECT id, grant_id, target_id, target_name, user_email
		FROM pam_sessions
		WHERE status = 'active' AND expires_at != '' AND expires_at <= ?`, nowStr)
	if err != nil {
		return expiredGrants, 0, fmt.Errorf("query expired sessions: %w", err)
	}
	type staleSession struct {
		id, grantID, targetID, targetName, userEmail string
	}
	var sessions []staleSession
	for sesRows.Next() {
		var ses staleSession
		if scanErr := sesRows.Scan(&ses.id, &ses.grantID, &ses.targetID, &ses.targetName, &ses.userEmail); scanErr != nil {
			sesRows.Close()
			return expiredGrants, 0, fmt.Errorf("scan expired session: %w", scanErr)
		}
		sessions = append(sessions, ses)
	}
	if err := sesRows.Err(); err != nil {
		sesRows.Close()
		return expiredGrants, 0, fmt.Errorf("iterate expired sessions: %w", err)
	}
	sesRows.Close()

	s.endLive(len(sessions), func(i int) { s.terminator.KillSession(sessions[i].id, "system:reaper", ReasonTimeEnded, true) })
	for _, ses := range sessions {
		res, updErr := s.db.ExecContext(ctx, `
			UPDATE pam_sessions
			SET status = 'expired', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
				terminated_by = 'system:reaper', termination_reason = ?
			WHERE id = ? AND status = 'active'`, nowStr, ReasonTimeEnded, ses.id)
		if updErr != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			expiredSessions++
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "session.expired",
					Outcome:    "success",
					ActorEmail: "system:reaper",
					ActorRole:  "system",
					TargetID:   ses.targetID,
					TargetName: ses.targetName,
					SessionID:  ses.id,
					GrantID:    ses.grantID,
					Reason:     ReasonTimeEnded,
					Details:    map[string]any{"session_user": ses.userEmail},
				})
			}
		}
	}

	// 3. Auto-expire stale unapproved pending requests (immediate requests older than pendingRequestTTL,
	//    or scheduled future requests whose requested window has already elapsed without approval).
	now := s.nowUTC()
	pendingCutoff := now.Add(-s.getPendingRequestTTL())
	pendRows, pErr := s.db.QueryContext(ctx, `
		SELECT r.id, r.target_id, t.name, r.requester_email, r.created_at, r.starts_at, r.duration_minutes
		FROM access_requests r
		JOIN targets t ON t.id = r.target_id
		WHERE r.status = 'pending'`)
	if pErr != nil {
		return expiredGrants, expiredSessions, fmt.Errorf("query pending requests for expiry: %w", pErr)
	}
	type stalePending struct {
		id, targetID, targetName, requesterEmail, reason string
	}
	var stalePendings []stalePending
	for pendRows.Next() {
		var id, targetID, targetName, reqEmail, createdAt, startsAt string
		var durMins int
		if scanErr := pendRows.Scan(&id, &targetID, &targetName, &reqEmail, &createdAt, &startsAt, &durMins); scanErr != nil {
			pendRows.Close()
			return expiredGrants, expiredSessions, fmt.Errorf("scan pending request for expiry: %w", scanErr)
		}
		if startsAt != "" {
			if sched, parseErr := store.ParseTime(startsAt); parseErr == nil {
				windowEnd := sched.Add(time.Duration(durMins) * time.Minute)
				if !now.Before(windowEnd) {
					stalePendings = append(stalePendings, stalePending{
						id: id, targetID: targetID, targetName: targetName, requesterEmail: reqEmail,
						reason: "Scheduled maintenance window elapsed without approval",
					})
				}
			}
			continue
		}
		if created, parseErr := store.ParseTime(createdAt); parseErr == nil && !created.After(pendingCutoff) {
			stalePendings = append(stalePendings, stalePending{
				id: id, targetID: targetID, targetName: targetName, requesterEmail: reqEmail,
				reason: fmt.Sprintf("Pending request expired automatically after %s without approval", s.getPendingRequestTTL()),
			})
		}
	}
	if err := pendRows.Err(); err != nil {
		pendRows.Close()
		return expiredGrants, expiredSessions, fmt.Errorf("iterate pending requests for expiry: %w", err)
	}
	pendRows.Close()

	for _, sp := range stalePendings {
		res, updErr := s.db.ExecContext(ctx, `
			UPDATE access_requests
			SET status = 'expired', reviewed_at = ?, review_note = ?
			WHERE id = ? AND status = 'pending'`,
			nowStr, sp.reason, sp.id,
		)
		if updErr != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			expiredGrants++
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "access.request_expired",
					Outcome:    "success",
					ActorEmail: "system:reaper",
					ActorRole:  "system",
					TargetID:   sp.targetID,
					TargetName: sp.targetName,
					GrantID:    sp.id,
					Reason:     sp.reason,
					Details:    map[string]any{"requester_email": sp.requesterEmail},
				})
			}
		}
	}

	s.endUnauthorised(ctx)
	return expiredGrants, expiredSessions, nil
}

// RevokeAllForUser revokes all active grants, cancels any pending access requests, revokes ephemeral SSH CA certs,
// and kills all live sessions for a disabled/offboarded user.
func (s *Service) RevokeAllForUser(ctx context.Context, userID, actorEmail, reason string) (revokedGrants int, killedSessions int) {
	ctx = context.WithoutCancel(ctx) // finish and log this even if the caller hangs up
	nowStr := store.FormatTime(s.nowUTC())
	var cancelledPending int64
	if pendRes, pErr := s.db.ExecContext(ctx, `
		UPDATE access_requests
		SET status = 'cancelled', reviewed_at = ?, review_note = ?
		WHERE requester_id = ? AND status = 'pending'`,
		nowStr, "Cancelled on user offboarding: "+reason, userID,
	); pErr == nil {
		cancelledPending, _ = pendRes.RowsAffected()
	}

	rows, err := s.db.QueryContext(ctx, `SELECT id FROM access_requests WHERE requester_id = ? AND status = 'approved'`, userID)
	if err == nil {
		var grantIDs []string
		for rows.Next() {
			var gid string
			if rows.Scan(&gid) == nil {
				grantIDs = append(grantIDs, gid)
			}
		}
		rows.Close()
		for _, gid := range grantIDs {
			res, updErr := s.db.ExecContext(ctx, `
				UPDATE access_requests SET status = 'revoked', revoked_at = ?, review_note = ?
				WHERE id = ? AND status = 'approved'`, nowStr, reason, gid)
			if updErr == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					revokedGrants++
				}
			}
			if s.terminator != nil {
				killedSessions += s.terminator.KillByGrant(gid, actorEmail, reason, false)
			}
			if s.certRevokeHook != nil {
				s.certRevokeHook(ctx, &auth.User{Email: actorEmail, Role: auth.RoleAdmin}, "", "", gid, "Auto-revoked on user offboarding: "+reason)
			}
		}
	}

	// Also capture any remaining active sessions for this user (for instance where the parent grant
	// already transitioned out of 'approved') so both live proxy connections and SSH CA certs are killed.
	if sRows, qErr := s.db.QueryContext(ctx, `SELECT id FROM pam_sessions WHERE user_id = ? AND status = 'active'`, userID); qErr == nil {
		var remainingSessionIDs []string
		for sRows.Next() {
			var sid string
			if sRows.Scan(&sid) == nil {
				remainingSessionIDs = append(remainingSessionIDs, sid)
			}
		}
		sRows.Close()
		for _, sid := range remainingSessionIDs {
			if s.terminator != nil && s.terminator.KillSession(sid, actorEmail, reason, false) {
				killedSessions++
			}
			if s.certRevokeHook != nil {
				s.certRevokeHook(ctx, &auth.User{Email: actorEmail, Role: auth.RoleAdmin}, "", sid, "", "Auto-revoked on user offboarding: "+reason)
			}
		}
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE pam_sessions
		SET status = 'killed', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
			terminated_by = ?, termination_reason = ?
		WHERE user_id = ? AND status = 'active'`,
		nowStr, actorEmail, reason, userID,
	)
	if err == nil {
		if n, _ := res.RowsAffected(); int(n) > killedSessions {
			killedSessions = int(n)
		}
	}
	if s.audit != nil && (revokedGrants > 0 || cancelledPending > 0 || killedSessions > 0) {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "user.offboard_access_revoked",
			Outcome:    "success",
			Severity:   "high",
			ActorEmail: actorEmail,
			ActorRole:  "admin",
			Reason:     reason,
			Details: map[string]any{
				"offboarded_user_id":         userID,
				"revoked_grants":             revokedGrants,
				"cancelled_pending_requests": cancelledPending,
				"killed_sessions":            killedSessions,
			},
		})
	}
	return revokedGrants, killedSessions
}

// hashFinished is hashRecording for a session that has just been cut off. If guacd writes the recording, it can go on for a moment.
func (s *Service) hashFinished(path, session, sealed string) (sha string, size int64, err error) {
	if sealed != "" || filepath.Ext(path) != ".guac" {
		return s.hashRecording(path, session, sealed)
	}
	err = recfile.WhenFinished(path, func() (err error) {
		sha, size, err = s.hashRecording(path, session, sealed)
		return err
	})
	return sha, size, err
}

// hashUnfinished takes the hash of recordings whose session was killed or has ended, if the server stopped before guacd was done with them.
func (s *Service) hashUnfinished(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, grant_id, target_id, target_name, recording_path, recording_key FROM pam_sessions
		WHERE status != 'active' AND recording_path != '' AND recording_sha256 = '' AND ended_at >= ?`, store.FormatTime(s.nowUTC().Add(-7*24*time.Hour)))
	if err != nil {
		log.Printf("recordings without a hash: %v", err)
		return
	}
	type unfinished struct{ id, grant, target, name, path, key string }
	var all []unfinished
	for rows.Next() {
		var u unfinished
		if err := rows.Scan(&u.id, &u.grant, &u.target, &u.name, &u.path, &u.key); err != nil {
			break
		}
		if s.recordingsDir == "" || recordingPathWithinDir(s.recordingsDir, u.path) {
			all = append(all, u)
		}
	}
	rows.Close()
	var wg sync.WaitGroup
	for _, u := range all {
		wg.Go(func() {
			sha, size, err := s.hashFinished(u.path, u.id, u.key)
			if err == nil {
				err = changeOne(s.db.ExecContext(ctx, `UPDATE pam_sessions SET recording_sha256 = ?, recording_bytes = ? WHERE id = ? AND recording_sha256 = ''`, sha, size, u.id))
			}
			if err != nil {
				log.Printf("session %s: the recording has no hash: %v", u.id, err)
				return
			}
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{Action: "session.recording_sealed", Outcome: "success", ActorEmail: "system:recovery", ActorRole: "system",
					TargetID: u.target, TargetName: u.name, SessionID: u.id, GrantID: u.grant, Reason: "The server had stopped before it could do this at the end of the session",
					Details: map[string]any{"recording_sha256": sha, "recording_bytes": size}})
			}
		})
	}
	wg.Wait()
}

// RecoverOrphanedSessions cleans up any sessions left in 'active' state after an abrupt crash or restart.
// If an unsealed partial .cast recording file exists on disk, it computes and stores its SHA-256 digest and byte size
// without mutating the evidence file, transitions the row to 'failed', and appends a session.recovered audit event.
func (s *Service) RecoverOrphanedSessions(ctx context.Context) (int, error) {
	if s.recordingsDir != "" {
		s.findMovedRecordings(ctx)
		s.removeLeftovers(ctx)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, grant_id, target_id, target_name, user_email, recording_path, recording_sha256, recording_bytes, recording_key
		FROM pam_sessions
		WHERE status = 'active'
		ORDER BY started_at ASC`)
	if err != nil {
		return 0, fmt.Errorf("query orphaned active sessions: %w", err)
	}

	type orphan struct {
		id, grantID, targetID, targetName, userEmail string
		recordingPath, recordingSHA256, recordingKey string
		recordingBytes                               int64
	}
	var orphans []orphan
	for rows.Next() {
		var o orphan
		if scanErr := rows.Scan(
			&o.id, &o.grantID, &o.targetID, &o.targetName, &o.userEmail,
			&o.recordingPath, &o.recordingSHA256, &o.recordingBytes, &o.recordingKey,
		); scanErr != nil {
			rows.Close()
			return 0, fmt.Errorf("scan orphaned session: %w", scanErr)
		}
		orphans = append(orphans, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	defer s.hashUnfinished(ctx)

	// guacd can still be writing the recordings of desktops that were open. All of them are waited for at the same time.
	type hashed struct {
		sha   string
		bytes int64
		err   error
	}
	hashes := make([]hashed, len(orphans))
	var wg sync.WaitGroup
	for i, o := range orphans {
		if o.recordingPath != "" && (s.recordingsDir == "" || recordingPathWithinDir(s.recordingsDir, o.recordingPath)) {
			wg.Go(func() {
				h := &hashes[i]
				h.sha, h.bytes, h.err = s.hashFinished(o.recordingPath, o.id, o.recordingKey)
			})
		}
	}
	wg.Wait()

	const reason = "Recovered orphaned active session after unclean server restart"
	nowStr := store.FormatTime(s.nowUTC())
	recovered := 0

	for i, o := range orphans {
		recSHA := o.recordingSHA256
		recBytes := o.recordingBytes
		recordingFound := false
		recordingSealed := false

		if o.recordingPath != "" {
			if s.recordingsDir != "" && !recordingPathWithinDir(s.recordingsDir, o.recordingPath) {
				if s.audit != nil {
					_, _ = s.audit.Record(ctx, audit.Entry{
						Action:     "session.recording_path_rejected",
						Outcome:    "refused",
						Severity:   "high",
						ActorEmail: "system:recovery",
						ActorRole:  "system",
						TargetID:   o.targetID,
						TargetName: o.targetName,
						SessionID:  o.id,
						GrantID:    o.grantID,
						Reason:     "Crash recovery refused to hash recording path outside configured recordings storage root",
						Details: map[string]any{
							"recording_path": o.recordingPath,
						},
					})
				}
			} else if h := hashes[i]; h.err == nil {
				recordingFound = true
				if recSHA == "" {
					recSHA = h.sha
					recBytes = h.bytes
					recordingSealed = true
				}
			}
		}

		res, updErr := s.db.ExecContext(ctx, `
			UPDATE pam_sessions
			SET status = 'failed',
				recording_sha256 = ?,
				recording_bytes = ?,
				ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END,
				terminated_by = 'system:recovery',
				termination_reason = ?
			WHERE id = ? AND status = 'active'`,
			recSHA, recBytes, nowStr, reason, o.id,
		)
		if updErr != nil {
			return recovered, fmt.Errorf("recover orphaned session %s: %w", o.id, updErr)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			recovered++
			if recordingSealed && strings.HasSuffix(o.recordingPath, ".guac") { // guacd wrote it, so it can be encrypted only now
				if err := s.EncryptFinishedRecording(ctx, o.id); err != nil {
					log.Printf("session %s: the recording is not encrypted: %v", o.id, err)
				}
			}
			if s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "session.recovered",
					Outcome:    "success",
					Severity:   "high",
					ActorEmail: "system:recovery",
					ActorRole:  "system",
					TargetID:   o.targetID,
					TargetName: o.targetName,
					SessionID:  o.id,
					GrantID:    o.grantID,
					Reason:     reason,
					Details: map[string]any{
						"session_user":     o.userEmail,
						"recording_found":  recordingFound,
						"recording_sealed": recordingSealed,
						"recording_bytes":  recBytes,
						"recording_sha256": recSHA,
					},
				})
			}
		}
	}
	return recovered, nil
}

// hashRecording hashes what can be read of a recording.
func (s *Service) hashRecording(path, session, sealed string) (string, int64, error) {
	r, err := s.openRecording(path, session, sealed)
	if err != nil {
		return "", 0, err
	}
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// endLive ends open connections side by side, so that a client that has stopped answering does not hold up the others.
func (s *Service) endLive(n int, end func(i int)) {
	if s.terminator == nil {
		return
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { end(i) })
	}
	wg.Wait()
}

// endUnauthorised ends open sessions that nobody would be allowed to start now: the account was turned off, the access
// was ended, the target was deleted, or the person is no longer on the target's list. Most of these end sessions at
// once. This also catches a session that was just starting, and a change of groups at the identity provider.
func (s *Service) endUnauthorised(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.id, s.grant_id, s.target_id, s.target_name, s.user_email, r.requester_email, r.status, t.deleted_at, t.allowed_principals,
			COALESCE(u.enabled, 0), COALESCE(u.idp_groups, '[]')
		FROM pam_sessions s JOIN access_requests r ON r.id = s.grant_id JOIN targets t ON t.id = s.target_id LEFT JOIN users u ON u.id = s.user_id
		WHERE s.status = 'active' AND (u.enabled IS NOT 1 OR r.status IN ('revoked', 'denied', 'cancelled') OR t.deleted_at != '' OR t.allowed_principals != '')`)
	if err != nil {
		log.Printf("could not check open sessions: %v", err)
		return
	}
	type session struct{ id, grantID, targetID, targetName, user, reason string }
	var end []session
	for rows.Next() {
		var ses session
		var requester, status, deleted, list, raw string
		var enabled int
		if err := rows.Scan(&ses.id, &ses.grantID, &ses.targetID, &ses.targetName, &ses.user, &requester, &status, &deleted, &list, &enabled, &raw); err != nil {
			log.Printf("could not check open sessions: %v", err)
			break
		}
		var groups []string
		_ = json.Unmarshal([]byte(raw), &groups)
		switch {
		case enabled == 0:
			ses.reason = "The account was turned off"
		case deleted != "":
			ses.reason = "The target was deleted"
		case status != string(RequestApproved) && status != string(RequestExpired):
			ses.reason = "The access was ended"
		case !IsPrincipalAllowed(list, requester, groups...):
			ses.reason = "This person is no longer on the list for this target"
		default:
			continue
		}
		end = append(end, ses)
	}
	rows.Close()
	live := make([]bool, len(end))
	s.endLive(len(end), func(i int) { live[i] = s.terminator.KillSession(end[i].id, "system:policy", end[i].reason, false) })
	for i, ses := range end {
		killed := live[i]
		if s.certRevokeHook != nil {
			s.certRevokeHook(ctx, nil, "", ses.id, "", "Auto-revoked: "+ses.reason)
		}
		res, err := s.db.ExecContext(ctx, `
			UPDATE pam_sessions
			SET status = 'killed', ended_at = CASE WHEN ended_at = '' THEN ? ELSE ended_at END, terminated_by = 'system:policy', termination_reason = ?
			WHERE id = ? AND status = 'active'`, store.FormatTime(s.nowUTC()), ses.reason, ses.id)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); (n > 0 || killed) && s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{Action: "session.killed", Outcome: "success", Severity: "high", ActorEmail: "system:policy", ActorRole: "system",
				TargetID: ses.targetID, TargetName: ses.targetName, SessionID: ses.id, GrantID: ses.grantID, Reason: ses.reason,
				Details: map[string]any{"session_user": ses.user, "live_killed": killed}})
		}
	}
}

// StartReaper ends grants and sessions whose time is up, and reminds approvers of what is waiting, until ctx is cancelled.
func (s *Service) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	go s.startReminders(ctx)
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _, _ = s.ExpireStaleGrants(ctx)
			}
		}
	}()
}

func scanSession(scanner interface{ Scan(...any) error }) (PAMSession, error) {
	var ses PAMSession
	var proto, status string
	if err := scanner.Scan(
		&ses.ID, &ses.GrantID, &ses.TargetID, &ses.TargetName, &proto, &ses.UserID, &ses.UserEmail,
		&ses.ClientIP, &status, &ses.HostKeyFingerprint, &ses.RecordingPath, &ses.RecordingSHA256,
		&ses.RecordingBytes, &ses.CommandCount, &ses.FlaggedCommandCount, &ses.StartedAt, &ses.EndedAt, &ses.ExpiresAt,
		&ses.TerminatedBy, &ses.TerminationReason, &ses.RecordingKey, &ses.Reason, &ses.TicketRef,
	); err != nil {
		return PAMSession{}, err
	}
	ses.Protocol = Protocol(proto)
	ses.Status = SessionStatus(status)
	ses.HasRecording = ses.RecordingPath != ""
	return ses, nil
}
