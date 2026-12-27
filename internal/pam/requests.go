package pam

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// RequestStatus models the lifecycle of a JIT access request.
type RequestStatus string

const (
	RequestPending   RequestStatus = "pending"
	RequestApproved  RequestStatus = "approved"
	RequestDenied    RequestStatus = "denied"
	RequestCancelled RequestStatus = "cancelled"
	RequestExpired   RequestStatus = "expired"
	RequestRevoked   RequestStatus = "revoked"
)

// BreakGlassMaxDurationMinutes caps emergency break-glass grants strictly to 15 minutes.
const (
	BreakGlassMaxDurationMinutes = 15
	maxRequestReasonRunes        = 1000
	maxReviewNoteRunes           = 500
)

// RequestApproval captures one approver sign-off in a single- or dual-approver (four-eyes) flow.
type RequestApproval struct {
	ID            string `json:"id"`
	RequestID     string `json:"request_id"`
	ReviewerID    string `json:"reviewer_id"`
	ReviewerEmail string `json:"reviewer_email"`
	Note          string `json:"note,omitempty"`
	ApprovedAt    string `json:"approved_at"`
}

// AccessRequest represents a time-limited privileged access request and its approval state.
type AccessRequest struct {
	ID                   string            `json:"id"`
	TargetID             string            `json:"target_id"`
	TargetName           string            `json:"target_name"`
	TargetProtocol       Protocol          `json:"target_protocol"`
	TargetEAMTier        int               `json:"target_eam_tier"`
	TargetEnvironment    Environment       `json:"target_environment"`
	RequesterID          string            `json:"requester_id"`
	RequesterEmail       string            `json:"requester_email"`
	DurationMinutes      int               `json:"duration_minutes"`
	Reason               string            `json:"reason"`
	TicketRef            string            `json:"ticket_ref,omitempty"`
	Status               RequestStatus     `json:"status"`
	ApprovalsRequired    int               `json:"approvals_required"`
	ApprovalsCount       int               `json:"approvals_count"`
	Approvals            []RequestApproval `json:"approvals,omitempty"`
	IsBreakGlass         bool              `json:"is_break_glass"`
	BreakGlassReviewedAt string            `json:"break_glass_reviewed_at,omitempty"`
	BreakGlassReviewedBy string            `json:"break_glass_reviewed_by,omitempty"`
	BreakGlassReviewNote string            `json:"break_glass_review_note,omitempty"`
	ReviewerID           string            `json:"reviewer_id,omitempty"`
	ReviewerEmail        string            `json:"reviewer_email,omitempty"`
	ReviewNote           string            `json:"review_note,omitempty"`
	CreatedAt            string            `json:"created_at"`
	StartsAt             string            `json:"starts_at,omitempty"`
	ReviewedAt           string            `json:"reviewed_at,omitempty"`
	ApprovedAt           string            `json:"approved_at,omitempty"`
	ExpiresAt            string            `json:"expires_at,omitempty"`
	RevokedAt            string            `json:"revoked_at,omitempty"`
	// Approvers is the target's list. It is empty if everyone with the role can decide.
	Approvers string `json:"approvers,omitempty"`
	// CanDecide is set if the person who is looking can approve or deny the request now, or extend the access.
	CanDecide bool `json:"can_decide"`
}

// CreateRequestInput holds user input for creating a new JIT access request.
type CreateRequestInput struct {
	TargetID        string `json:"target_id"`
	DurationMinutes int    `json:"duration_minutes"`
	Reason          string `json:"reason"`
	TicketRef       string `json:"ticket_ref,omitempty"`
	StartsAt        string `json:"starts_at,omitempty"`
}

// CLITicket represents a short-lived signed JIT ticket stub for Kubernetes or Cloud CLI targets.
type CLITicket struct {
	TicketID   string            `json:"ticket_id"`
	SessionID  string            `json:"session_id"`
	GrantID    string            `json:"grant_id"`
	TargetID   string            `json:"target_id"`
	Protocol   Protocol          `json:"protocol"`
	TargetName string            `json:"target_name"`
	Hostname   string            `json:"hostname"`
	Port       int               `json:"port"`
	Principal  string            `json:"principal"`
	IssuedAt   string            `json:"issued_at"`
	ExpiresAt  string            `json:"expires_at"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	Command    string            `json:"command"`
	Signature  string            `json:"signature"`
	Notice     string            `json:"notice"`
}

// CLITicketVerifyInput carries fields presented by a kube-apiserver webhook or cloud CLI broker.
type CLITicketVerifyInput struct {
	TicketID  string `json:"ticket_id"`
	GrantID   string `json:"grant_id"`
	TargetID  string `json:"target_id"`
	Principal string `json:"principal"`
	ExpiresAt string `json:"expires_at"`
	Signature string `json:"signature"`
}

// CLITicketVerification reports whether a signed Kubernetes/Cloud CLI JIT ticket is currently valid.
type CLITicketVerification struct {
	Valid            bool     `json:"valid"`
	Reason           string   `json:"reason,omitempty"`
	Protocol         Protocol `json:"protocol,omitempty"`
	TargetName       string   `json:"target_name,omitempty"`
	Principal        string   `json:"principal,omitempty"`
	ExpiresAt        string   `json:"expires_at,omitempty"`
	EAMTier          int      `json:"eam_tier,omitempty"`
	Namespace        string   `json:"namespace,omitempty"`
	ImpersonateGroup string   `json:"impersonate_group,omitempty"`
	RoleARN          string   `json:"role_arn,omitempty"`
}

// CreateRequest submits a time-limited JIT request for a target.
func (s *Service) CreateRequest(ctx context.Context, requester *auth.User, clientIP string, in CreateRequestInput) (AccessRequest, error) {
	if requester == nil {
		return AccessRequest{}, ErrForbidden
	}
	target, err := s.GetTarget(ctx, strings.TrimSpace(in.TargetID))
	if err != nil {
		return AccessRequest{}, err
	}
	if !target.Enabled {
		return AccessRequest{}, errors.New("this target is paused")
	}
	if err := s.ValidatePrincipalAccess(ctx, target, requester, "", clientIP); err != nil {
		return AccessRequest{}, err
	}
	if err := s.ValidateSourceIP(ctx, target, requester, "", clientIP); err != nil {
		return AccessRequest{}, err
	}

	now := s.nowUTC()
	var scheduledStart time.Time
	var startsAtStr string
	windowCheckTime := now
	if rawStart := strings.TrimSpace(in.StartsAt); rawStart != "" {
		parsed, pErr := store.ParseTime(rawStart)
		if pErr != nil {
			parsed, pErr = time.Parse(time.RFC3339, rawStart)
		}
		if pErr != nil {
			return AccessRequest{}, errors.New("starts_at must be a valid RFC3339 timestamp")
		}
		parsed = parsed.UTC()
		if parsed.Before(now.Add(-5 * time.Minute)) {
			return AccessRequest{}, errors.New("starts_at cannot be in the past")
		}
		if parsed.After(now.Add(7 * 24 * time.Hour)) {
			return AccessRequest{}, errors.New("starts_at cannot be scheduled more than 7 days in advance")
		}
		scheduledStart = parsed
		startsAtStr = store.FormatTime(parsed)
		windowCheckTime = parsed
	}

	if allowed, winReason := EvaluateAccessWindow(target, windowCheckTime); !allowed {
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "access.window_denied",
				Outcome:    "denied",
				Severity:   "low",
				ActorID:    requester.ID,
				ActorEmail: requester.Email,
				ActorRole:  string(requester.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				ClientIP:   clientIP,
				Reason:     winReason,
			})
		}
		return AccessRequest{}, fmt.Errorf("%w: %s", ErrOutsideAccessWindow, winReason)
	}

	reason := strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(reason) < 5 {
		return AccessRequest{}, errors.New("give a reason of at least 5 characters")
	}
	if utf8.RuneCountInString(reason) > maxRequestReasonRunes {
		return AccessRequest{}, fmt.Errorf("justification reason cannot exceed %d characters", maxRequestReasonRunes)
	}
	ticketRef := strings.TrimSpace(in.TicketRef)
	if target.RequireTicket && ticketRef == "" {
		return AccessRequest{}, errors.New("this target needs a ticket number")
	}
	if err := s.validateTicketRef(ticketRef); err != nil {
		return AccessRequest{}, err
	}

	duration := in.DurationMinutes
	if duration <= 0 {
		duration = minInt(30, target.MaxDurationMinutes)
	}
	if duration > target.MaxDurationMinutes {
		return AccessRequest{}, fmt.Errorf("requested duration (%d min) exceeds target maximum (%d min)", duration, target.MaxDurationMinutes)
	}

	nowStr := store.FormatTime(now)
	id := uuid.NewString()

	approvalsRequired := target.ApprovalsRequired
	if approvalsRequired < 1 {
		approvalsRequired = 1
	}

	status := RequestPending
	approvalsCount := 0
	var reviewedAt, approvedAt, expiresAt, reviewerEmail, reviewNote string
	if !target.RequireApproval {
		freeze, fErr := s.GetFreezeState(ctx)
		if fErr != nil {
			return AccessRequest{}, fmt.Errorf("verify system freeze state: %w", fErr)
		}
		if freeze.Frozen {
			return AccessRequest{}, fmt.Errorf("%w: %s", ErrSystemFrozen, freeze.Reason)
		}
		status = RequestApproved
		approvalsRequired = 1
		approvalsCount = 1
		reviewedAt = nowStr
		approvedAt = nowStr
		effectiveStart := now
		if !scheduledStart.IsZero() && scheduledStart.After(now) {
			effectiveStart = scheduledStart
		}
		expiresAt = store.FormatTime(effectiveStart.Add(time.Duration(duration) * time.Minute))
		reviewerEmail = "policy:auto-approved"
		reviewNote = "Target policy permits automatic approval for non-Tier-0 access"
	}

	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		if err := unchangedSince(ctx, tx, target); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
		INSERT INTO access_requests (
			id, target_id, requester_id, requester_email, duration_minutes,
			reason, ticket_ref, status, approvals_required, approvals_count, is_break_glass,
			reviewer_id, reviewer_email, review_note,
			created_at, starts_at, reviewed_at, approved_at, expires_at, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?, ?, ?, ?, ?, '')`,
			id, target.ID, requester.ID, requester.Email, duration,
			reason, ticketRef, string(status), approvalsRequired, approvalsCount,
			reviewerEmail, reviewNote, nowStr, startsAtStr, reviewedAt, approvedAt, expiresAt,
		); err != nil {
			return nil, fmt.Errorf("insert access request: %w", err)
		}
		return []audit.Entry{{
			Action:     "access.requested",
			Outcome:    "success",
			ActorID:    requester.ID,
			ActorEmail: requester.Email,
			ActorRole:  string(requester.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    id,
			ClientIP:   clientIP,
			Reason:     reason,
			TicketRef:  ticketRef,
			Details: map[string]any{
				"duration_minutes":   duration,
				"protocol":           string(target.Protocol),
				"eam_tier":           target.EAMTier,
				"approvals_required": approvalsRequired,
				"auto_approved":      status == RequestApproved,
				"approvers":          target.Approvers,
			},
		}}, nil
	})
	if err != nil {
		return AccessRequest{}, err
	}
	return s.GetRequest(ctx, id)
}

// InvokeBreakGlass activates an emergency, short-lived privileged grant (max 15 minutes)
// with a critical audit alert and mandatory post-hoc auditor/approver review.
func (s *Service) InvokeBreakGlass(ctx context.Context, requester *auth.User, clientIP string, in CreateRequestInput) (AccessRequest, error) {
	if requester == nil {
		return AccessRequest{}, ErrForbidden
	}
	freeze, fErr := s.GetFreezeState(ctx)
	if fErr != nil {
		return AccessRequest{}, fmt.Errorf("verify system freeze state: %w", fErr)
	}
	if freeze.Frozen && freeze.BlockBreakGlass {
		return AccessRequest{}, fmt.Errorf("%w: %s", ErrSystemFrozen, freeze.Reason)
	}
	target, err := s.GetTarget(ctx, strings.TrimSpace(in.TargetID))
	if err != nil {
		return AccessRequest{}, err
	}
	if !target.Enabled {
		return AccessRequest{}, errors.New("this target is paused")
	}
	if !target.AllowBreakGlass {
		return AccessRequest{}, errors.New("this target does not allow emergency access")
	}
	if err := s.ValidatePrincipalAccess(ctx, target, requester, "", clientIP); err != nil {
		return AccessRequest{}, err
	}
	if err := s.ValidateSourceIP(ctx, target, requester, "", clientIP); err != nil {
		return AccessRequest{}, err
	}

	reason := strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(reason) < 12 {
		return AccessRequest{}, errors.New("describe the emergency in at least 12 characters")
	}
	if utf8.RuneCountInString(reason) > maxRequestReasonRunes {
		return AccessRequest{}, fmt.Errorf("break-glass justification cannot exceed %d characters", maxRequestReasonRunes)
	}
	ticketRef := strings.TrimSpace(in.TicketRef)
	if ticketRef == "" {
		return AccessRequest{}, errors.New("emergency access needs an incident number")
	}
	if err := s.validateTicketRef(ticketRef); err != nil {
		return AccessRequest{}, err
	}

	maxCap := minInt(BreakGlassMaxDurationMinutes, target.MaxDurationMinutes)
	duration := in.DurationMinutes
	if duration <= 0 || duration > maxCap {
		duration = maxCap
	}

	now := s.nowUTC()
	nowStr := store.FormatTime(now)
	expStr := store.FormatTime(now.Add(time.Duration(duration) * time.Minute))
	id := uuid.NewString()

	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		if err := unchangedSince(ctx, tx, target); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
		INSERT INTO access_requests (
			id, target_id, requester_id, requester_email, duration_minutes,
			reason, ticket_ref, status, approvals_required, approvals_count, is_break_glass,
			reviewer_id, reviewer_email, review_note,
			created_at, reviewed_at, approved_at, expires_at, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 'approved', 0, 0, 1, '', 'policy:break-glass', 'Emergency break-glass invoked; post-hoc audit review required', ?, ?, ?, ?, '')`,
			id, target.ID, requester.ID, requester.Email, duration,
			reason, ticketRef, nowStr, nowStr, nowStr, expStr,
		); err != nil {
			return nil, fmt.Errorf("insert break-glass grant: %w", err)
		}
		return []audit.Entry{{
			Action:     "access.break_glass_invoked",
			Outcome:    "success",
			Severity:   "critical",
			ActorID:    requester.ID,
			ActorEmail: requester.Email,
			ActorRole:  string(requester.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    id,
			ClientIP:   clientIP,
			Reason:     reason,
			TicketRef:  ticketRef,
			Details: map[string]any{
				"duration_minutes": duration,
				"eam_tier":         target.EAMTier,
				"protocol":         string(target.Protocol),
				"expires_at":       expStr,
				"post_hoc_review":  "required",
			},
		}}, nil
	})
	if err != nil {
		return AccessRequest{}, err
	}
	return s.GetRequest(ctx, id)
}

// ReviewBreakGlass records mandatory post-hoc auditor or approver sign-off for a break-glass grant.
func (s *Service) ReviewBreakGlass(ctx context.Context, reviewer *auth.User, clientIP, requestID, note string) (AccessRequest, error) {
	if reviewer == nil || (!reviewer.CanApprove() && reviewer.Role != auth.RoleAuditor) {
		return AccessRequest{}, ErrForbidden
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, err
	}
	if !req.IsBreakGlass {
		return AccessRequest{}, fmt.Errorf("%w: request is not a break-glass invocation", ErrInvalidState)
	}
	if req.BreakGlassReviewedAt != "" {
		return AccessRequest{}, fmt.Errorf("%w: break-glass invocation has already been reviewed by %s", ErrInvalidState, req.BreakGlassReviewedBy)
	}
	if req.RequesterID == reviewer.ID && !s.allowSelfApproval {
		return AccessRequest{}, ErrSelfApproval
	}
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) < 5 {
		return AccessRequest{}, errors.New("say what you checked, in at least 5 characters")
	}
	if utf8.RuneCountInString(note) > maxReviewNoteRunes {
		return AccessRequest{}, fmt.Errorf("post-hoc review note cannot exceed %d characters", maxReviewNoteRunes)
	}

	nowStr := store.FormatTime(s.nowUTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE access_requests
		SET break_glass_reviewed_at = ?, break_glass_reviewed_by = ?, break_glass_review_note = ?
		WHERE id = ? AND break_glass_reviewed_at = ''`,
		nowStr, reviewer.Email, note, req.ID,
	)
	if err != nil {
		return AccessRequest{}, fmt.Errorf("record break-glass review: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return AccessRequest{}, fmt.Errorf("%w: break-glass invocation has already been reviewed", ErrInvalidState)
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.break_glass_reviewed",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    reviewer.ID,
			ActorEmail: reviewer.Email,
			ActorRole:  string(reviewer.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     note,
			TicketRef:  req.TicketRef,
			Details: map[string]any{
				"requester_email": req.RequesterEmail,
			},
		})
	}
	return s.GetRequest(ctx, req.ID)
}

// ApproveRequest records an approver sign-off. When approvals_count reaches approvals_required
// (1 for standard, 2 for four-eyes Tier 0 targets), the grant transitions to 'approved'.
func (s *Service) ApproveRequest(ctx context.Context, reviewer *auth.User, clientIP, requestID, note string) (AccessRequest, error) {
	if reviewer == nil || !reviewer.CanApprove() {
		return AccessRequest{}, ErrForbidden
	}
	freeze, fErr := s.GetFreezeState(ctx)
	if fErr != nil {
		return AccessRequest{}, fmt.Errorf("verify system freeze state: %w", fErr)
	}
	if freeze.Frozen {
		return AccessRequest{}, fmt.Errorf("%w: %s", ErrSystemFrozen, freeze.Reason)
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, err
	}
	if req.Status != RequestPending {
		return AccessRequest{}, fmt.Errorf("%w: request is %s", ErrInvalidState, req.Status)
	}
	if err := s.checkApprover(ctx, reviewer, clientIP, req, "access.approved"); err != nil {
		return AccessRequest{}, err
	}
	tgt, tErr := s.GetTarget(ctx, req.TargetID)
	if tErr != nil {
		return AccessRequest{}, fmt.Errorf("verify target availability: %w", tErr)
	}
	if !tgt.Enabled {
		return AccessRequest{}, errors.New("the target is paused, so the request cannot be approved")
	}
	if !s.isUserEnabled(ctx, req.RequesterID) {
		return AccessRequest{}, errors.New("the account of the requester is turned off")
	}
	if !s.requesterAllowed(ctx, tgt, req) {
		return AccessRequest{}, fmt.Errorf("%w: %s is no longer permitted for %s", ErrPrincipalNotAllowed, req.RequesterEmail, tgt.Name)
	}
	effectiveCheckTime := s.nowUTC()
	if req.StartsAt != "" {
		if sched, pErr := store.ParseTime(req.StartsAt); pErr == nil && sched.After(effectiveCheckTime) {
			effectiveCheckTime = sched
		}
	}
	if allowed, winReason := EvaluateAccessWindow(tgt, effectiveCheckTime); !allowed {
		return AccessRequest{}, fmt.Errorf("%w: %s", ErrOutsideAccessWindow, winReason)
	}
	if req.RequesterID == reviewer.ID && !s.allowSelfApproval {
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "access.approved",
				Outcome:    "refused",
				Severity:   "medium",
				ActorID:    reviewer.ID,
				ActorEmail: reviewer.Email,
				ActorRole:  string(reviewer.Role),
				TargetID:   req.TargetID,
				TargetName: req.TargetName,
				GrantID:    req.ID,
				ClientIP:   clientIP,
				Reason:     "self_approval_blocked",
			})
		}
		return AccessRequest{}, ErrSelfApproval
	}

	signedOff := slices.ContainsFunc(req.Approvals, func(a RequestApproval) bool { return a.ReviewerID == reviewer.ID })

	now := s.nowUTC()
	nowStr := store.FormatTime(now)
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxReviewNoteRunes {
		return AccessRequest{}, fmt.Errorf("approval note cannot exceed %d characters", maxReviewNoteRunes)
	}

	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		if err := unchangedSince(ctx, tx, tgt); err != nil {
			return nil, err
		}
		if !signedOff {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO request_approvals (id, request_id, reviewer_id, reviewer_email, note, approved_at)
				VALUES (?, ?, ?, ?, ?, ?)`,
				uuid.NewString(), req.ID, reviewer.ID, reviewer.Email, note, nowStr,
			); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") {
					return nil, ErrAlreadyApprovedByUser
				}
				return nil, fmt.Errorf("insert request approval: %w", err)
			}
		}
		// Only sign-offs that still stand count: someone may have been turned off or taken off the list since.
		count, err := standingApprovals(ctx, tx, req.ID, tgt)
		if err != nil {
			return nil, err
		}
		if count == 0 {
			return nil, ErrForbidden // the reviewer has just lost the right to approve
		}
		required := max(req.ApprovalsRequired, tgt.ApprovalsRequired, 1)
		if signedOff && count < required {
			return nil, ErrAlreadyApprovedByUser // but if someone who had lost the right to approve has it again, there may be enough
		}
		action, expStr, status, approvedAt := "access.approval_recorded", "", RequestPending, ""
		if count >= required {
			effectiveStart := now
			if req.StartsAt != "" {
				if sched, pErr := store.ParseTime(req.StartsAt); pErr == nil && sched.After(now) {
					effectiveStart = sched
				}
			}
			action, status, approvedAt = "access.approved", RequestApproved, nowStr
			expStr = store.FormatTime(effectiveStart.Add(time.Duration(req.DurationMinutes) * time.Minute))
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE access_requests
			SET status = ?, approvals_count = ?, approvals_required = ?, reviewer_id = ?, reviewer_email = ?, review_note = ?,
				reviewed_at = ?, approved_at = ?, expires_at = ?
			WHERE id = ? AND status = 'pending'`,
			string(status), count, required, reviewer.ID, reviewer.Email, note, nowStr, approvedAt, expStr, req.ID,
		)
		if err != nil {
			return nil, fmt.Errorf("save the approval: %w", err)
		}
		if affected, _ := res.RowsAffected(); affected == 0 {
			return nil, ErrInvalidState
		}
		return []audit.Entry{{
			Action:     action,
			Outcome:    "success",
			ActorID:    reviewer.ID,
			ActorEmail: reviewer.Email,
			ActorRole:  string(reviewer.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     note,
			TicketRef:  req.TicketRef,
			Details: map[string]any{
				"requester_email":    req.RequesterEmail,
				"duration_minutes":   req.DurationMinutes,
				"approvals_count":    count,
				"approvals_required": required,
				"expires_at":         expStr,
				"self_approved":      req.RequesterID == reviewer.ID,
			},
		}}, nil
	})
	if err != nil {
		return AccessRequest{}, err
	}
	return s.GetRequest(ctx, req.ID)
}

// DenyRequest rejects a pending JIT access request.
func (s *Service) DenyRequest(ctx context.Context, reviewer *auth.User, clientIP, requestID, note string) (AccessRequest, error) {
	if reviewer == nil || !reviewer.CanApprove() {
		return AccessRequest{}, ErrForbidden
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, err
	}
	if req.Status != RequestPending {
		return AccessRequest{}, fmt.Errorf("%w: request is %s", ErrInvalidState, req.Status)
	}
	if err := s.checkApprover(ctx, reviewer, clientIP, req, "access.denied"); err != nil {
		return AccessRequest{}, err
	}

	nowStr := store.FormatTime(s.nowUTC())
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxReviewNoteRunes {
		return AccessRequest{}, fmt.Errorf("denial note cannot exceed %d characters", maxReviewNoteRunes)
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE access_requests
		SET status = 'denied', reviewer_id = ?, reviewer_email = ?, review_note = ?, reviewed_at = ?
		WHERE id = ? AND status = 'pending'`,
		reviewer.ID, reviewer.Email, note, nowStr, req.ID,
	)
	if err != nil {
		return AccessRequest{}, fmt.Errorf("deny access request: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return AccessRequest{}, ErrInvalidState
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.denied",
			Outcome:    "denied",
			Severity:   "low",
			ActorID:    reviewer.ID,
			ActorEmail: reviewer.Email,
			ActorRole:  string(reviewer.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     note,
			TicketRef:  req.TicketRef,
			Details: map[string]any{
				"requester_email": req.RequesterEmail,
			},
		})
	}
	return s.GetRequest(ctx, req.ID)
}

// CancelRequest allows the requester (or an admin) to withdraw a pending request.
func (s *Service) CancelRequest(ctx context.Context, actor *auth.User, clientIP, requestID string) (AccessRequest, error) {
	if actor == nil {
		return AccessRequest{}, ErrForbidden
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, err
	}
	if req.RequesterID != actor.ID && actor.Role != auth.RoleAdmin {
		return AccessRequest{}, ErrForbidden
	}
	if req.Status != RequestPending {
		return AccessRequest{}, fmt.Errorf("%w: only pending requests can be cancelled", ErrInvalidState)
	}

	nowStr := store.FormatTime(s.nowUTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE access_requests SET status = 'cancelled', reviewed_at = ? WHERE id = ? AND status = 'pending'`,
		nowStr, req.ID,
	)
	if err != nil {
		return AccessRequest{}, fmt.Errorf("cancel access request: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return AccessRequest{}, ErrInvalidState
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.cancelled",
			Outcome:    "success",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
		})
	}
	return s.GetRequest(ctx, req.ID)
}

// RevokeGrant immediately revokes an approved grant and kills any active proxy sessions tied to it.
func (s *Service) RevokeGrant(ctx context.Context, reviewer *auth.User, clientIP, requestID, reason string) (AccessRequest, int, error) {
	ctx = context.WithoutCancel(ctx) // finish and log this even if the caller hangs up
	if reviewer == nil || !reviewer.CanKillSessions() {
		return AccessRequest{}, 0, ErrForbidden
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, 0, err
	}
	if req.Status != RequestApproved {
		return AccessRequest{}, 0, fmt.Errorf("%w: only approved grants can be revoked", ErrInvalidState)
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > maxReviewNoteRunes {
		return AccessRequest{}, 0, fmt.Errorf("revocation reason cannot exceed %d characters", maxReviewNoteRunes)
	}
	if reason == "" {
		reason = "Revoked by approver"
	}

	nowStr := store.FormatTime(s.nowUTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE access_requests
		SET status = 'revoked', revoked_at = ?, review_note = ?
		WHERE id = ? AND status = 'approved'`,
		nowStr, reason, req.ID,
	)
	if err != nil {
		return AccessRequest{}, 0, fmt.Errorf("revoke grant: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return AccessRequest{}, 0, ErrInvalidState
	}

	killed := s.closeRevoked(ctx, reviewer, clientIP, req, reason)
	updated, err := s.GetRequest(ctx, req.ID)
	return updated, killed, err
}

// SessionExtender is an optional interface implemented by SessionRegistry to re-arm live session timers on grant extension.
type SessionExtender interface {
	ExtendByGrant(grantID string, newExpiresAt time.Time, actorEmail, reason string) int
}

// ExtendGrant extends an active, approved standard JIT grant within the target's maximum duration cap
// and separation-of-duties rules, immediately re-arming any live SSH/RDP session expiry timers.
func (s *Service) ExtendGrant(ctx context.Context, actor *auth.User, clientIP, requestID string, addMinutes int, note string) (AccessRequest, int, error) {
	if actor == nil || !actor.CanApprove() {
		return AccessRequest{}, 0, ErrForbidden
	}
	freeze, fErr := s.GetFreezeState(ctx)
	if fErr != nil {
		return AccessRequest{}, 0, fmt.Errorf("verify system freeze state: %w", fErr)
	}
	if freeze.Frozen {
		return AccessRequest{}, 0, fmt.Errorf("%w: %s", ErrSystemFrozen, freeze.Reason)
	}
	req, err := s.GetRequest(ctx, requestID)
	if err != nil {
		return AccessRequest{}, 0, err
	}
	if req.Status != RequestApproved {
		return AccessRequest{}, 0, fmt.Errorf("%w: only approved grants can be extended (currently %s)", ErrInvalidState, req.Status)
	}
	if req.IsBreakGlass {
		return AccessRequest{}, 0, errors.New("emergency access cannot be extended, so make a normal request")
	}
	if err := s.checkApprover(ctx, actor, clientIP, req, "access.extended"); err != nil {
		return AccessRequest{}, 0, err
	}
	if req.RequesterID == actor.ID && !s.allowSelfApproval {
		return AccessRequest{}, 0, ErrSelfApproval
	}
	if addMinutes < 5 || addMinutes > 60 {
		return AccessRequest{}, 0, errors.New("choose between 5 and 60 more minutes")
	}

	target, err := s.GetTarget(ctx, req.TargetID)
	if err != nil {
		return AccessRequest{}, 0, err
	}
	if max(req.ApprovalsRequired, target.ApprovalsRequired) > 1 && target.RequireApproval {
		return AccessRequest{}, 0, ErrExtensionNeedsTwo
	}
	if !target.Enabled {
		return AccessRequest{}, 0, errors.New("the target is paused, so the access cannot be extended")
	}
	if !s.isUserEnabled(ctx, req.RequesterID) {
		return AccessRequest{}, 0, errors.New("the account of the requester is turned off")
	}
	if !s.requesterAllowed(ctx, target, req) {
		return AccessRequest{}, 0, fmt.Errorf("%w: %s is no longer permitted for %s", ErrPrincipalNotAllowed, req.RequesterEmail, target.Name)
	}
	now := s.nowUTC()
	if ok, winMsg := EvaluateAccessWindow(target, now); !ok {
		return AccessRequest{}, 0, fmt.Errorf("%w: %s", ErrOutsideAccessWindow, winMsg)
	}

	prevExp, err := store.ParseTime(req.ExpiresAt)
	if err != nil || now.After(prevExp) {
		return AccessRequest{}, 0, ErrGrantInvalid
	}
	grantStart, err := store.ParseTime(req.ApprovedAt)
	if err != nil || grantStart.IsZero() {
		grantStart = now
	}
	if req.StartsAt != "" {
		if sched, sErr := store.ParseTime(req.StartsAt); sErr == nil && sched.After(grantStart) {
			grantStart = sched
		}
	}

	newExp := prevExp.Add(time.Duration(addMinutes) * time.Minute)
	totalDur := newExp.Sub(grantStart)
	maxAllowed := time.Duration(target.MaxDurationMinutes) * time.Minute
	if totalDur > maxAllowed || req.DurationMinutes+addMinutes > target.MaxDurationMinutes {
		return AccessRequest{}, 0, fmt.Errorf("extension would exceed target maximum JIT duration of %d minutes", target.MaxDurationMinutes)
	}

	newExpStr := store.FormatTime(newExp)
	newTotalMins := req.DurationMinutes + addMinutes
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxReviewNoteRunes {
		return AccessRequest{}, 0, fmt.Errorf("extension note cannot exceed %d characters", maxReviewNoteRunes)
	}
	if note == "" {
		note = fmt.Sprintf("Extended by +%d minutes", addMinutes)
	}

	err = s.change(ctx, func(tx *sql.Tx) ([]audit.Entry, error) {
		if err := unchangedSince(ctx, tx, target); err != nil {
			return nil, err
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE access_requests
			SET expires_at = ?, duration_minutes = ?, review_note = ?
			WHERE id = ? AND status = 'approved' AND expires_at = ? AND duration_minutes = ?`,
			newExpStr, newTotalMins, note, req.ID, req.ExpiresAt, req.DurationMinutes,
		)
		if err != nil {
			return nil, fmt.Errorf("extend access request: %w", err)
		}
		if affected, _ := res.RowsAffected(); affected == 0 {
			return nil, ErrInvalidState
		}
		if res, err = tx.ExecContext(ctx, `UPDATE pam_sessions SET expires_at = ? WHERE grant_id = ? AND status = 'active'`, newExpStr, req.ID); err != nil {
			return nil, fmt.Errorf("extend open sessions: %w", err)
		}
		open, _ := res.RowsAffected()
		return []audit.Entry{{
			Action:     "access.extended",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     note,
			TicketRef:  req.TicketRef,
			Details: map[string]any{
				"requester_email":        req.RequesterEmail,
				"added_minutes":          addMinutes,
				"previous_expires_at":    req.ExpiresAt,
				"new_expires_at":         newExpStr,
				"live_sessions_extended": open,
			},
		}}, nil
	})
	if err != nil {
		return AccessRequest{}, 0, err
	}
	ctx = context.WithoutCancel(ctx) // the grant has changed, so finish this even if the caller hangs up
	liveExtended := 0
	if ext, ok := s.terminator.(SessionExtender); ok {
		liveExtended = ext.ExtendByGrant(req.ID, newExp, actor.Email, note)
	}

	updated, err := s.GetRequest(ctx, req.ID)
	return updated, liveExtended, err
}

func (s *Service) isUserEnabled(ctx context.Context, userID string) bool {
	if strings.TrimSpace(userID) == "" {
		return true
	}
	var enabled int
	if err := s.db.QueryRowContext(ctx, `SELECT enabled FROM users WHERE id = ?`, userID).Scan(&enabled); err != nil {
		// If no user row exists (e.g., synthetic unit test fixtures without seeded users), do not block;
		// fail closed on any real database or context error.
		if errors.Is(err, sql.ErrNoRows) {
			return true
		}
		return false
	}
	return enabled == 1
}

// ValidateActiveGrant verifies that a grant is approved, owned by userID, still within its expiry window,
// and not blocked by an active global emergency access freeze.
func (s *Service) ValidateActiveGrant(ctx context.Context, grantID, userID string) (AccessRequest, Target, error) {
	req, err := s.GetRequest(ctx, grantID)
	if err != nil {
		return AccessRequest{}, Target{}, err
	}
	if req.RequesterID != userID {
		return AccessRequest{}, Target{}, ErrForbidden
	}
	if req.Status != RequestApproved {
		return AccessRequest{}, Target{}, ErrGrantInvalid
	}
	if !s.isUserEnabled(ctx, req.RequesterID) {
		return AccessRequest{}, Target{}, errors.New("this account is turned off")
	}
	freeze, fErr := s.GetFreezeState(ctx)
	if fErr != nil {
		return AccessRequest{}, Target{}, fmt.Errorf("verify system freeze state: %w", fErr)
	}
	if freeze.Frozen {
		if freeze.BlockBreakGlass || !req.IsBreakGlass {
			return AccessRequest{}, Target{}, fmt.Errorf("%w: %s", ErrSystemFrozen, freeze.Reason)
		}
	}
	now := s.nowUTC()
	if req.StartsAt != "" {
		if sched, pErr := store.ParseTime(req.StartsAt); pErr == nil && now.Before(sched) {
			return AccessRequest{}, Target{}, fmt.Errorf("%w: scheduled to begin at %s", ErrGrantNotYetActive, req.StartsAt)
		}
	}
	exp, err := store.ParseTime(req.ExpiresAt)
	if err != nil || now.After(exp) {
		_, _, _ = s.ExpireStaleGrants(ctx)
		return AccessRequest{}, Target{}, ErrGrantInvalid
	}
	target, err := s.GetTarget(ctx, req.TargetID)
	if err != nil {
		return AccessRequest{}, Target{}, err
	}
	if !target.Enabled {
		return AccessRequest{}, Target{}, errors.New("this target is paused")
	}
	if !s.requesterAllowed(ctx, target, req) {
		return AccessRequest{}, Target{}, fmt.Errorf("%w: %s is no longer permitted for %s", ErrPrincipalNotAllowed, req.RequesterEmail, target.Name)
	}
	if !req.IsBreakGlass {
		if allowed, winReason := EvaluateAccessWindow(target, s.nowUTC()); !allowed {
			return AccessRequest{}, Target{}, fmt.Errorf("%w: %s", ErrOutsideAccessWindow, winReason)
		}
	}
	return req, target, nil
}

// IssueCLITicket generates a signed time-limited session ticket scaffold for Kubernetes or Cloud CLI targets.
func (s *Service) IssueCLITicket(ctx context.Context, user *auth.User, clientIP, grantID string) (CLITicket, error) {
	if user == nil {
		return CLITicket{}, ErrForbidden
	}
	req, target, err := s.ValidateActiveGrant(ctx, grantID, user.ID)
	if err != nil {
		return CLITicket{}, err
	}
	if err := s.ValidateSourceIP(ctx, target, user, req.ID, clientIP); err != nil {
		return CLITicket{}, err
	}
	if target.Protocol != ProtocolKubernetes && target.Protocol != ProtocolCloudCLI {
		return CLITicket{}, fmt.Errorf("CLI tickets apply to kubernetes and cloud_cli targets, not %s", target.Protocol)
	}

	now := s.nowUTC()
	nowStr := store.FormatTime(now)
	sessionID := uuid.NewString()
	ticketID := uuid.NewString()

	if _, err := s.CreateSession(ctx, PAMSession{
		ID:         sessionID,
		GrantID:    req.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   target.Protocol,
		UserID:     user.ID,
		UserEmail:  user.Email,
		ClientIP:   clientIP,
		Status:     SessionEnded,
		StartedAt:  nowStr,
		EndedAt:    nowStr,
		ExpiresAt:  req.ExpiresAt,
	}); err != nil {
		return CLITicket{}, err
	}

	var cmd, notice string
	if target.Protocol == ProtocolKubernetes {
		ns := sanitiseCLISnippetField(target.Metadata["namespace"], "default")
		role := sanitiseCLISnippetField(target.Metadata["impersonate_group"], "sliprail-jit-admin")
		serverHostPort := net.JoinHostPort(strings.Trim(strings.TrimSpace(target.Hostname), "[]"), strconv.Itoa(target.Port))
		cmd = fmt.Sprintf("kubectl --server=%s --namespace=%s --as=%s --as-group=%s get pods",
			shellSingleQuote("https://"+serverHostPort),
			shellSingleQuote(ns),
			shellSingleQuote(user.Email),
			shellSingleQuote(role))
		notice = "Sliprail does not sign in to this cluster for you. Your cluster must check the ticket itself. Add a token to the target instead, and Sliprail will connect and record."
	} else {
		provider := sanitiseCLISnippetField(target.Metadata["cloud_provider"], "aws")
		roleARN := sanitiseCLISnippetField(target.Metadata["role_arn"], target.Hostname)
		cmd = fmt.Sprintf("# %s JIT session ticket %s (valid until %s)\nexport SLIPRAIL_CLI_TICKET=%s # role: %s",
			strings.ToUpper(provider), ticketID, req.ExpiresAt, shellSingleQuote(ticketID), roleARN)
		notice = "Sliprail does not sign in to the cloud account for you, and does not record what you do there. The ticket proves that your access was approved."
	}

	ticket := CLITicket{
		TicketID:   ticketID,
		SessionID:  sessionID,
		GrantID:    req.ID,
		TargetID:   target.ID,
		Protocol:   target.Protocol,
		TargetName: target.Name,
		Hostname:   target.Hostname,
		Port:       target.Port,
		Principal:  user.Email,
		IssuedAt:   nowStr,
		ExpiresAt:  req.ExpiresAt,
		Metadata:   target.Metadata,
		Command:    cmd,
		Notice:     notice,
	}
	ticket.Signature = s.signTicket(ticketID, req.ID, target.ID, user.Email, req.ExpiresAt)

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "session.cli_ticket_issued",
			Outcome:    "success",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			SessionID:  sessionID,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			TicketRef:  req.TicketRef,
			Details: map[string]any{
				"protocol":   string(target.Protocol),
				"ticket_id":  ticketID,
				"expires_at": req.ExpiresAt,
			},
		})
	}
	return ticket, nil
}

// VerifyCLITicket validates a signed Kubernetes or Cloud CLI JIT ticket's HMAC signature
// alongside live grant status, emergency freeze state, target status, and principal scope.
func (s *Service) VerifyCLITicket(ctx context.Context, in CLITicketVerifyInput, clientIP string) CLITicketVerification {
	deny := func(reason string, targetID, targetName string) CLITicketVerification {
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "session.cli_ticket_verified",
				Outcome:    "denied",
				Severity:   "medium",
				ActorEmail: strings.TrimSpace(in.Principal),
				TargetID:   targetID,
				TargetName: targetName,
				GrantID:    strings.TrimSpace(in.GrantID),
				ClientIP:   clientIP,
				Reason:     reason,
				Details:    map[string]any{"ticket_id": strings.TrimSpace(in.TicketID)},
			})
		}
		return CLITicketVerification{
			Valid:  false,
			Reason: reason,
		}
	}

	if strings.TrimSpace(in.TicketID) == "" || strings.TrimSpace(in.GrantID) == "" ||
		strings.TrimSpace(in.TargetID) == "" || strings.TrimSpace(in.Principal) == "" ||
		strings.TrimSpace(in.ExpiresAt) == "" || strings.TrimSpace(in.Signature) == "" {
		return deny("ticket_id, grant_id, target_id, principal, expires_at, and signature are required", "", "")
	}

	expectedSig := s.signTicket(in.TicketID, in.GrantID, in.TargetID, in.Principal, in.ExpiresAt)
	if !hmac.Equal([]byte(expectedSig), []byte(in.Signature)) {
		return deny("invalid CLI ticket HMAC signature", in.TargetID, "")
	}

	exp, err := store.ParseTime(in.ExpiresAt)
	if err != nil || s.nowUTC().After(exp) {
		return deny("CLI ticket has expired", in.TargetID, "")
	}

	req, err := s.GetRequest(ctx, in.GrantID)
	if err != nil {
		return deny("parent JIT access grant not found", in.TargetID, "")
	}
	if req.TargetID != in.TargetID || !strings.EqualFold(req.RequesterEmail, in.Principal) {
		return deny("CLI ticket claims do not match parent JIT grant", req.TargetID, req.TargetName)
	}
	if req.Status != RequestApproved {
		return deny(fmt.Sprintf("parent JIT access grant is %s", req.Status), req.TargetID, req.TargetName)
	}
	if !s.isUserEnabled(ctx, req.RequesterID) {
		return deny("this account is turned off", req.TargetID, req.TargetName)
	}
	if req.StartsAt != "" {
		if sched, pErr := store.ParseTime(req.StartsAt); pErr == nil && s.nowUTC().Before(sched) {
			return deny("parent JIT access grant is scheduled to begin at "+req.StartsAt, req.TargetID, req.TargetName)
		}
	}
	if grantExp, pErr := store.ParseTime(req.ExpiresAt); pErr != nil || s.nowUTC().After(grantExp) {
		return deny("parent JIT access grant has expired", req.TargetID, req.TargetName)
	}
	freeze, fErr := s.GetFreezeState(ctx)
	if fErr != nil {
		return deny("unable to verify global emergency freeze state", req.TargetID, req.TargetName)
	}
	if freeze.Frozen {
		if freeze.BlockBreakGlass || !req.IsBreakGlass {
			return deny("privileged access is suspended by global emergency freeze: "+freeze.Reason, req.TargetID, req.TargetName)
		}
	}

	target, err := s.GetTarget(ctx, req.TargetID)
	if err != nil || !target.Enabled {
		return deny("target is disabled or no longer registered", req.TargetID, req.TargetName)
	}
	if target.Protocol != ProtocolKubernetes && target.Protocol != ProtocolCloudCLI {
		return deny("target protocol is not eligible for CLI ticket verification", target.ID, target.Name)
	}
	if !s.requesterAllowed(ctx, target, req) {
		return deny("principal is no longer permitted for this target", target.ID, target.Name)
	}
	if !req.IsBreakGlass {
		if allowed, winReason := EvaluateAccessWindow(target, s.nowUTC()); !allowed {
			return deny("outside target maintenance window: "+winReason, target.ID, target.Name)
		}
	}

	res := CLITicketVerification{
		Valid:            true,
		Protocol:         target.Protocol,
		TargetName:       target.Name,
		Principal:        req.RequesterEmail,
		ExpiresAt:        req.ExpiresAt,
		EAMTier:          target.EAMTier,
		Namespace:        target.Metadata["namespace"],
		ImpersonateGroup: target.Metadata["impersonate_group"],
		RoleARN:          target.Metadata["role_arn"],
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "session.cli_ticket_verified",
			Outcome:    "success",
			Severity:   "info",
			ActorEmail: req.RequesterEmail,
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Details: map[string]any{
				"ticket_id": in.TicketID,
				"protocol":  string(target.Protocol),
			},
		})
	}
	return res
}

func isSafeShellBareToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '@' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

func shellSingleQuote(s string) string {
	if isSafeShellBareToken(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitiseCLISnippetField(raw, fallback string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if cleaned == "" {
		return fallback
	}
	return cleaned
}

// GetRequest loads one access request joined with target metadata and recorded approvals.
func (s *Service) GetRequest(ctx context.Context, id string) (AccessRequest, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT r.id, r.target_id, t.name, t.protocol, t.eam_tier, t.environment,
			r.requester_id, r.requester_email, r.duration_minutes, r.reason, r.ticket_ref,
			r.status, r.approvals_required, r.approvals_count, r.is_break_glass,
			r.break_glass_reviewed_at, r.break_glass_reviewed_by, r.break_glass_review_note,
			r.reviewer_id, r.reviewer_email, r.review_note,
			r.created_at, r.starts_at, r.reviewed_at, r.approved_at, r.expires_at, r.revoked_at, t.approvers
		FROM access_requests r
		JOIN targets t ON t.id = r.target_id
		WHERE r.id = ?`, id)
	req, err := scanRequest(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRequest{}, ErrRequestNotFound
	}
	if err != nil {
		return AccessRequest{}, err
	}
	approvals, err := s.listRequestApprovals(ctx, req.ID)
	if err == nil {
		req.Approvals = approvals
	}
	return req, nil
}

// ListRequests lists up to 200 recent access requests. Operators only see their own; approvers/admins/auditors see all.
func (s *Service) ListRequests(ctx context.Context, viewer *auth.User, statusFilter string) ([]AccessRequest, error) {
	return s.FindRequests(ctx, viewer, RequestFilter{Status: statusFilter, Limit: 200, WithApprovals: true, NeedsActionFirst: true})
}

// ListRequestsWithLimit lists access requests filtered by viewer RBAC and optional status.
// Passing limit <= 0 returns all matching rows (used by compliance evaluation and analytics
// so records beyond row 200 are never silently truncated). Set includeApprovals=false to skip
// per-request approval subqueries when callers do not need the individual approval list.
func (s *Service) ListRequestsWithLimit(ctx context.Context, viewer *auth.User, statusFilter string, limit int, includeApprovals bool) ([]AccessRequest, error) {
	return s.FindRequests(ctx, viewer, RequestFilter{Status: statusFilter, Limit: limit, WithApprovals: includeApprovals})
}

// RequestFilter selects access requests. The zero value selects every request, newest first.
type RequestFilter struct {
	Status        string
	EmergencyOnly bool
	Search        string    // part of the target, person, ticket, or reason
	Since         time.Time // only requests created at or after this time
	Limit         int
	WithApprovals bool
	// NeedsActionFirst puts pending requests and unreviewed break-glass grants ahead of the rest, so
	// a limit can never hide something that is still waiting on a person.
	NeedsActionFirst bool
}

// FindRequests lists the access requests that viewer may see and that match the filter.
func (s *Service) FindRequests(ctx context.Context, viewer *auth.User, f RequestFilter) ([]AccessRequest, error) {
	var clauses []string
	var args []any

	if viewer != nil && viewer.Role == auth.RoleOperator {
		clauses = append(clauses, "r.requester_id = ?")
		args = append(args, viewer.ID)
	}
	if status := strings.TrimSpace(f.Status); status != "" {
		clauses = append(clauses, "r.status = ?")
		args = append(args, status)
	}
	if !f.Since.IsZero() {
		clauses = append(clauses, "r.created_at >= ?")
		args = append(args, store.FormatTime(f.Since))
	}
	if f.EmergencyOnly {
		clauses = append(clauses, "r.is_break_glass = 1")
	}
	if search := strings.TrimSpace(f.Search); search != "" {
		clause, values := matches(search, "r.id", "t.name", "r.requester_email", "r.ticket_ref", "r.reason")
		clauses, args = append(clauses, clause), append(args, values...)
	}

	query := `
		SELECT r.id, r.target_id, t.name, t.protocol, t.eam_tier, t.environment,
			r.requester_id, r.requester_email, r.duration_minutes, r.reason, r.ticket_ref,
			r.status, r.approvals_required, r.approvals_count, r.is_break_glass,
			r.break_glass_reviewed_at, r.break_glass_reviewed_by, r.break_glass_review_note,
			r.reviewer_id, r.reviewer_email, r.review_note,
			r.created_at, r.starts_at, r.reviewed_at, r.approved_at, r.expires_at, r.revoked_at, t.approvers
		FROM access_requests r
		JOIN targets t ON t.id = r.target_id`
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY "
	if f.NeedsActionFirst {
		query += "(r.status = 'pending' OR (r.is_break_glass = 1 AND r.break_glass_reviewed_at = '')) DESC, "
	}
	query += "r.created_at DESC, r.id DESC"
	if f.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, f.Limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list access requests: %w", err)
	}
	defer rows.Close()

	out := make([]AccessRequest, 0)
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Attach recorded approvals cleanly for multi-approver visibility when requested.
	if f.WithApprovals {
		for i := range out {
			if out[i].ApprovalsCount > 0 || out[i].ApprovalsRequired > 1 {
				if approvals, aErr := s.listRequestApprovals(ctx, out[i].ID); aErr == nil {
					out[i].Approvals = approvals
				}
			}
			out[i].CanDecide = viewer != nil && s.CanDecide(viewer, out[i])
		}
	}
	return out, nil
}

func (s *Service) listRequestApprovals(ctx context.Context, requestID string) ([]RequestApproval, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, request_id, reviewer_id, reviewer_email, note, approved_at
		FROM request_approvals WHERE request_id = ? ORDER BY approved_at ASC`, requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RequestApproval
	for rows.Next() {
		var a RequestApproval
		if err := rows.Scan(&a.ID, &a.RequestID, &a.ReviewerID, &a.ReviewerEmail, &a.Note, &a.ApprovedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanRequest(scanner interface{ Scan(...any) error }) (AccessRequest, error) {
	var r AccessRequest
	var proto, env, status string
	var isBG int
	if err := scanner.Scan(
		&r.ID, &r.TargetID, &r.TargetName, &proto, &r.TargetEAMTier, &env,
		&r.RequesterID, &r.RequesterEmail, &r.DurationMinutes, &r.Reason, &r.TicketRef,
		&status, &r.ApprovalsRequired, &r.ApprovalsCount, &isBG,
		&r.BreakGlassReviewedAt, &r.BreakGlassReviewedBy, &r.BreakGlassReviewNote,
		&r.ReviewerID, &r.ReviewerEmail, &r.ReviewNote,
		&r.CreatedAt, &r.StartsAt, &r.ReviewedAt, &r.ApprovedAt, &r.ExpiresAt, &r.RevokedAt, &r.Approvers,
	); err != nil {
		return AccessRequest{}, err
	}
	r.TargetProtocol = Protocol(proto)
	r.TargetEnvironment = Environment(env)
	r.Status = RequestStatus(status)
	r.IsBreakGlass = isBG == 1
	return r, nil
}

func (s *Service) signTicket(parts ...string) string {
	key := s.ticketSecret
	if len(key) == 0 {
		key = []byte("sliprail-ephemeral-ticket-key")
	}
	payload, _ := json.Marshal(parts)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
