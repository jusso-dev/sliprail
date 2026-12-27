package pam

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

const (
	// remindAboutRequest is how long a request waits before approvers hear about it again, unless it expires sooner.
	remindAboutRequest = pendingSLAOverdueThreshold
	// remindAboutReview is the same for emergency access that nobody has reviewed.
	remindAboutReview = 4 * time.Hour
	// remindAtStart is the same once the time has come that someone asked for, because the request expires soon after that.
	remindAtStart = 5 * time.Minute
	remindEvery   = time.Minute
)

// RemindAboutWaiting logs an event for each request that nobody has decided yet, and for emergency access that nobody has
// reviewed. Approvers get an email or an alert about it. The first one can have been lost, for example while the mail relay
// was down. There is one reminder for each, also after a restart.
func (s *Service) RemindAboutWaiting(ctx context.Context) (int, error) {
	now := s.nowUTC()
	after := min(remindAboutRequest, s.getPendingRequestTTL()/2)
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.id, r.target_id, t.name, t.approvers, r.requester_email, r.reason, r.ticket_ref, r.duration_minutes,
			r.approvals_required, r.approvals_count, r.is_break_glass, r.created_at,
			(SELECT COALESCE(group_concat(a.reviewer_email, ' '), '') FROM request_approvals a WHERE a.request_id = r.id)
		FROM access_requests r JOIN targets t ON t.id = r.target_id
		WHERE r.reminded_at = '' AND (r.status = 'pending' AND (r.created_at <= ? OR r.starts_at != '' AND r.starts_at <= ? AND r.created_at <= ?)
			OR r.is_break_glass = 1 AND r.break_glass_reviewed_at = '' AND r.created_at <= ?)
		ORDER BY r.created_at LIMIT 100`, store.FormatTime(now.Add(-after)), store.FormatTime(now), store.FormatTime(now.Add(-min(after, remindAtStart))), store.FormatTime(now.Add(-remindAboutReview)))
	if err != nil {
		return 0, fmt.Errorf("find requests that are waiting: %w", err)
	}
	defer rows.Close()
	type waiting struct {
		entry      audit.Entry
		breakGlass bool
	}
	var all []waiting
	for rows.Next() {
		var (
			w                                    waiting
			approvers, requester, made, approved string
			minutes, required, count             int
		)
		e := &w.entry
		if err := rows.Scan(&e.GrantID, &e.TargetID, &e.TargetName, &approvers, &requester, &e.Reason, &e.TicketRef, &minutes, &required, &count, &w.breakGlass, &made, &approved); err != nil {
			return 0, fmt.Errorf("find requests that are waiting: %w", err)
		}
		e.Action, e.Outcome, e.Severity, e.ActorEmail, e.ActorRole = "access.request_waiting", "success", "medium", "system:reminder", "system"
		if w.breakGlass {
			e.Action, e.Severity = "access.review_waiting", "high"
		}
		e.Details = map[string]any{"requester_email": requester, "approvers": approvers, "duration_minutes": minutes, "approvals_required": required, "approvals_count": count, "approved_by": approved, "requested_at": made}
		all = append(all, w)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("find requests that are waiting: %w", err)
	}
	rows.Close()

	sent := 0
	for _, w := range all {
		err := audit.Change(ctx, s.db, s.audit, func(tx *sql.Tx) ([]audit.Entry, error) {
			res, err := tx.ExecContext(ctx, `UPDATE access_requests SET reminded_at = ? WHERE id = ? AND reminded_at = ''
				AND (status = 'pending' OR is_break_glass = 1 AND break_glass_reviewed_at = '')`, store.FormatTime(now), w.entry.GrantID)
			if err != nil {
				return nil, err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil, nil // someone has just decided it
			}
			sent++
			return []audit.Entry{w.entry}, nil
		})
		if err != nil {
			return sent, fmt.Errorf("log a reminder: %w", err)
		}
	}
	return sent, nil
}

func (s *Service) startReminders(ctx context.Context) {
	ticker := time.NewTicker(remindEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.RemindAboutWaiting(ctx); err != nil && ctx.Err() == nil {
				log.Printf("reminders about waiting requests: %v", err)
			}
		}
	}
}
