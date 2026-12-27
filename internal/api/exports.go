package api

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

const maxCSVExportRows = 10000

func parseCSVExportLimit(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return maxCSVExportRows, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("limit must be a positive integer (1..%d)", maxCSVExportRows)
	}
	if v > maxCSVExportRows {
		return maxCSVExportRows, nil
	}
	return v, nil
}

func csvSafeCell(s string) string {
	return audit.SanitiseCSVCell(s)
}

func (s *Server) handleExportRequests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	limit, err := parseCSVExportLimit(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	statusFilter, err := choice(r.URL.Query(), "status", requestStatuses)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _, _ = s.PAM.ExpireStaleGrants(ctx)

	reqs, err := s.PAM.ListRequestsWithLimit(ctx, user, statusFilter, limit+1, false)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	truncated := len(reqs) > limit
	if truncated {
		reqs = reqs[:limit]
	}

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write([]string{
		"id",
		"created_at",
		"status",
		"target_name",
		"target_protocol",
		"eam_tier",
		"requester_email",
		"duration_minutes",
		"starts_at",
		"expires_at",
		"ticket_ref",
		"reason",
		"approvals_count",
		"approvals_required",
		"reviewer_email",
		"review_note",
		"is_break_glass",
		"break_glass_reviewed_by",
		"break_glass_reviewed_at",
	}); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to encode requests CSV header")
		return
	}
	for _, req := range reqs {
		if err := cw.Write([]string{
			csvSafeCell(req.ID),
			csvSafeCell(req.CreatedAt),
			csvSafeCell(string(req.Status)),
			csvSafeCell(req.TargetName),
			csvSafeCell(string(req.TargetProtocol)),
			strconv.Itoa(req.TargetEAMTier),
			csvSafeCell(req.RequesterEmail),
			strconv.Itoa(req.DurationMinutes),
			csvSafeCell(req.StartsAt),
			csvSafeCell(req.ExpiresAt),
			csvSafeCell(req.TicketRef),
			csvSafeCell(req.Reason),
			strconv.Itoa(req.ApprovalsCount),
			strconv.Itoa(req.ApprovalsRequired),
			csvSafeCell(req.ReviewerEmail),
			csvSafeCell(req.ReviewNote),
			strconv.FormatBool(req.IsBreakGlass),
			csvSafeCell(req.BreakGlassReviewedBy),
			csvSafeCell(req.BreakGlassReviewedAt),
		}); err != nil {
			WriteError(w, http.StatusInternalServerError, "failed to encode requests CSV row")
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to finalise requests CSV")
		return
	}

	if s.Audit != nil {
		_, _ = s.Audit.Record(ctx, audit.Entry{
			Action:     "requests.exported",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"format":        "csv",
				"status_filter": statusFilter,
				"row_count":     len(reqs),
				"truncated":     truncated,
			},
		})
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sliprail-access-requests.csv"`)
	w.Header().Set("X-Sliprail-Export-Count", strconv.Itoa(len(reqs)))
	w.Header().Set("X-Sliprail-Truncated", strconv.FormatBool(truncated))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	limit, err := parseCSVExportLimit(r)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query() // the same filters as the list
	statusFilter, protocol, err := sessionChoices(q)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _, _ = s.PAM.ExpireStaleGrants(ctx)

	sessions, err := s.PAM.FindSessions(ctx, user, pam.SessionFilter{Status: statusFilter, Protocol: protocol, AlertsOnly: isTrue(q.Get("alerts")), Search: strings.TrimSpace(q.Get("q")), Limit: limit + 1, NoReasons: isToken(user)})
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	truncated := len(sessions) > limit
	if truncated {
		sessions = sessions[:limit]
	}

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write([]string{
		"id",
		"started_at",
		"ended_at",
		"status",
		"target_name",
		"protocol",
		"user_email",
		"client_ip",
		"grant_id",
		"command_count",
		"flagged_command_count",
		"has_recording",
		"recording_sha256",
		"recording_bytes",
		"host_key_fingerprint",
		"terminated_by",
		"termination_reason",
		"reason",
		"ticket_ref",
	}); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to encode sessions CSV header")
		return
	}
	for _, ses := range sessions {
		if err := cw.Write([]string{
			csvSafeCell(ses.ID),
			csvSafeCell(ses.StartedAt),
			csvSafeCell(ses.EndedAt),
			csvSafeCell(string(ses.Status)),
			csvSafeCell(ses.TargetName),
			csvSafeCell(string(ses.Protocol)),
			csvSafeCell(ses.UserEmail),
			csvSafeCell(ses.ClientIP),
			csvSafeCell(ses.GrantID),
			strconv.Itoa(ses.CommandCount),
			strconv.Itoa(ses.FlaggedCommandCount),
			strconv.FormatBool(ses.HasRecording),
			csvSafeCell(ses.RecordingSHA256),
			strconv.FormatInt(ses.RecordingBytes, 10),
			csvSafeCell(ses.HostKeyFingerprint),
			csvSafeCell(ses.TerminatedBy),
			csvSafeCell(ses.TerminationReason),
			csvSafeCell(ses.Reason),
			csvSafeCell(ses.TicketRef),
		}); err != nil {
			WriteError(w, http.StatusInternalServerError, "failed to encode sessions CSV row")
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to finalise sessions CSV")
		return
	}

	if s.Audit != nil {
		_, _ = s.Audit.Record(ctx, audit.Entry{
			Action:     "sessions.exported",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"format":        "csv",
				"status_filter": statusFilter,
				"row_count":     len(sessions),
				"truncated":     truncated,
			},
		})
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="sliprail-sessions.csv"`)
	w.Header().Set("X-Sliprail-Export-Count", strconv.Itoa(len(sessions)))
	w.Header().Set("X-Sliprail-Truncated", strconv.FormatBool(truncated))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func sanitiseFilenameFragment(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 36; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

func (s *Server) handleExportSessionCommands(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	ses, err := s.PAM.GetSession(ctx, r.PathValue("id"))
	if err != nil {
		mapDomainError(w, err)
		return
	}
	if user.Role == auth.RoleOperator && ses.UserID != user.ID {
		WriteError(w, http.StatusForbidden, "cannot export another operator's session commands")
		return
	}

	cmds, err := s.PAM.ListSessionCommands(ctx, ses.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	flaggedOnly := strings.EqualFold(r.URL.Query().Get("flagged"), "true") || r.URL.Query().Get("flagged") == "1"
	filtered := cmds
	if flaggedOnly {
		filtered = make([]pam.SessionCommand, 0, len(cmds))
		for _, c := range cmds {
			if c.Flagged {
				filtered = append(filtered, c)
			}
		}
	}

	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	if err := cw.Write([]string{
		"seq",
		"elapsed_seconds",
		"recorded_at",
		"redacted",
		"flagged",
		"flag_reason",
		"command",
	}); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to encode commands CSV header")
		return
	}
	for _, c := range filtered {
		if err := cw.Write([]string{
			strconv.Itoa(c.Seq),
			strconv.FormatFloat(c.ElapsedSeconds, 'f', 3, 64),
			csvSafeCell(c.RecordedAt),
			strconv.FormatBool(c.Redacted),
			strconv.FormatBool(c.Flagged),
			csvSafeCell(c.FlagReason),
			csvSafeCell(c.Command),
		}); err != nil {
			WriteError(w, http.StatusInternalServerError, "failed to encode commands CSV row")
			return
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		WriteError(w, http.StatusInternalServerError, "failed to finalise commands CSV")
		return
	}

	if s.Audit != nil {
		_, _ = s.Audit.Record(ctx, audit.Entry{
			Action:     "session.commands_exported",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"format":       "csv",
				"flagged_only": flaggedOnly,
				"row_count":    len(filtered),
			},
		})
	}

	filename := fmt.Sprintf("sliprail-session-%s-commands.csv", sanitiseFilenameFragment(ses.ID))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
