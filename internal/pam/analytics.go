package pam

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

const pendingSLAOverdueThreshold = 30 * time.Minute

// DailyActivityBucket summarises JIT access requests, break-glass invocations, brokered sessions,
// and flagged SSH commands for a single calendar day in store.ReportZone.
type DailyActivityBucket struct {
	Date            string `json:"date"`
	Requests        int    `json:"requests"`
	BreakGlass      int    `json:"break_glass"`
	Sessions        int    `json:"sessions"`
	FlaggedCommands int    `json:"flagged_commands"`
}

// TopTargetStat ranks the most-requested and most-accessed privileged targets within the window.
type TopTargetStat struct {
	TargetID     string `json:"target_id"`
	TargetName   string `json:"target_name"`
	Protocol     string `json:"protocol"`
	EAMTier      int    `json:"eam_tier"`
	RequestCount int    `json:"request_count"`
	SessionCount int    `json:"session_count"`
}

// TopPrincipalStat ranks privileged operators by request and session activity within the window.
type TopPrincipalStat struct {
	UserEmail       string `json:"user_email"`
	RequestCount    int    `json:"request_count"`
	SessionCount    int    `json:"session_count"`
	BreakGlassCount int    `json:"break_glass_count"`
}

// AccessAnalytics provides an operational digest of privileged access volume, approval SLA
// latency, overdue pending requests, and top targets/principals over a rolling N-day window.
type AccessAnalytics struct {
	WindowDays                   int                   `json:"window_days"`
	GeneratedAt                  string                `json:"generated_at"`
	Daily                        []DailyActivityBucket `json:"daily"`
	TopTargets                   []TopTargetStat       `json:"top_targets"`
	TopPrincipals                []TopPrincipalStat    `json:"top_principals"`
	RequestsInWindow             int                   `json:"requests_in_window"`
	ApprovedCount                int                   `json:"approved_count"`
	DeniedCount                  int                   `json:"denied_count"`
	BreakGlassCount              int                   `json:"break_glass_count"`
	PendingOverdueCount          int                   `json:"pending_overdue_count"`
	SessionsInWindow             int                   `json:"sessions_in_window"`
	FlaggedCommandsInWindow      int                   `json:"flagged_commands_in_window"`
	ApprovalLatencyMedianSeconds float64               `json:"approval_latency_median_seconds"`
	ApprovalLatencyMeanSeconds   float64               `json:"approval_latency_mean_seconds"`
}

// ComputeAnalytics computes a rolling N-day privileged access digest scoped to the caller's role.
// Operators only see their own requests and sessions; approvers, auditors, and admins see org-wide metrics.
func (s *Service) ComputeAnalytics(ctx context.Context, actor *auth.User, days int) (AccessAnalytics, error) {
	if days <= 0 {
		days = 7
	}
	if days > 30 {
		days = 30
	}

	now := s.nowUTC()
	// Bucket by local day. Between midnight and 11am in Sydney, UTC is still on the previous date.
	local := now.In(store.ReportZone)
	windowStart := time.Date(local.Year(), local.Month(), local.Day()-(days-1), 0, 0, 0, 0, store.ReportZone)
	dayOf := func(t time.Time) string { return t.In(store.ReportZone).Format("2006-01-02") }

	buckets := make([]DailyActivityBucket, days)
	bucketIdx := make(map[string]int, days)
	for i := 0; i < days; i++ {
		d := windowStart.AddDate(0, 0, i).Format("2006-01-02")
		buckets[i] = DailyActivityBucket{Date: d}
		bucketIdx[d] = i
	}

	targets, err := s.ListTargets(ctx)
	if err != nil {
		return AccessAnalytics{}, err
	}
	targetMeta := make(map[string]Target, len(targets))
	for _, t := range targets {
		targetMeta[t.ID] = t
	}

	requests, err := s.FindRequests(ctx, actor, RequestFilter{Since: windowStart})
	if err != nil {
		return AccessAnalytics{}, err
	}
	sessions, err := s.FindSessions(ctx, actor, SessionFilter{Since: windowStart})
	if err != nil {
		return AccessAnalytics{}, err
	}

	out := AccessAnalytics{
		WindowDays:    days,
		GeneratedAt:   store.FormatTime(now),
		Daily:         buckets,
		TopTargets:    make([]TopTargetStat, 0),
		TopPrincipals: make([]TopPrincipalStat, 0),
	}

	targetAgg := make(map[string]*TopTargetStat)
	principalAgg := make(map[string]*TopPrincipalStat)

	ensureTarget := func(id, name, proto string, tier int) *TopTargetStat {
		st, ok := targetAgg[id]
		if !ok {
			if tm, found := targetMeta[id]; found {
				name = tm.Name
				proto = string(tm.Protocol)
				tier = tm.EAMTier
			}
			st = &TopTargetStat{
				TargetID:   id,
				TargetName: name,
				Protocol:   proto,
				EAMTier:    tier,
			}
			targetAgg[id] = st
		}
		return st
	}
	ensurePrincipal := func(email string) *TopPrincipalStat {
		st, ok := principalAgg[email]
		if !ok {
			st = &TopPrincipalStat{UserEmail: email}
			principalAgg[email] = st
		}
		return st
	}

	pending, err := s.FindRequests(ctx, actor, RequestFilter{Status: string(RequestPending)})
	if err != nil {
		return AccessAnalytics{}, err
	}
	for _, req := range pending {
		if createdAt, err := store.ParseTime(req.CreatedAt); err == nil && now.Sub(createdAt) >= pendingSLAOverdueThreshold {
			out.PendingOverdueCount++
		}
	}

	var latencies []float64
	for _, req := range requests {
		createdAt, parseErr := store.ParseTime(req.CreatedAt)
		if parseErr != nil {
			continue
		}
		out.RequestsInWindow++
		if idx, ok := bucketIdx[dayOf(createdAt)]; ok {
			out.Daily[idx].Requests++
			if req.IsBreakGlass {
				out.Daily[idx].BreakGlass++
			}
		}

		if req.IsBreakGlass {
			out.BreakGlassCount++
		}
		if req.ApprovedAt != "" { // still true after the grant expires or is revoked
			out.ApprovedCount++
		} else if req.Status == RequestDenied {
			out.DeniedCount++
		}

		if !req.IsBreakGlass && req.ApprovedAt != "" {
			if appAt, aErr := store.ParseTime(req.ApprovedAt); aErr == nil && !appAt.Before(createdAt) {
				latencies = append(latencies, appAt.Sub(createdAt).Seconds())
			}
		}

		tStat := ensureTarget(req.TargetID, req.TargetName, string(req.TargetProtocol), req.TargetEAMTier)
		tStat.RequestCount++
		pStat := ensurePrincipal(req.RequesterEmail)
		pStat.RequestCount++
		if req.IsBreakGlass {
			pStat.BreakGlassCount++
		}
	}

	for _, ses := range sessions {
		startedAt, parseErr := store.ParseTime(ses.StartedAt)
		if parseErr != nil {
			continue
		}
		out.SessionsInWindow++
		if idx, ok := bucketIdx[dayOf(startedAt)]; ok {
			out.Daily[idx].Sessions++
		}
		tStat := ensureTarget(ses.TargetID, ses.TargetName, string(ses.Protocol), 1)
		tStat.SessionCount++
		pStat := ensurePrincipal(ses.UserEmail)
		pStat.SessionCount++
	}

	// Count flagged SSH commands per day inside the rolling window.
	windowStartStr := store.FormatTime(windowStart)
	var cmdQuery string
	var cmdArgs []any
	if actor != nil && actor.Role == auth.RoleOperator {
		cmdQuery = `
			SELECT sc.recorded_at
			FROM session_commands sc
			JOIN pam_sessions s ON s.id = sc.session_id
			WHERE sc.flagged = 1 AND sc.recorded_at >= ? AND s.user_id = ?`
		cmdArgs = []any{windowStartStr, actor.ID}
	} else {
		cmdQuery = `SELECT recorded_at FROM session_commands WHERE flagged = 1 AND recorded_at >= ?`
		cmdArgs = []any{windowStartStr}
	}
	rows, qErr := s.db.QueryContext(ctx, cmdQuery, cmdArgs...)
	if qErr != nil {
		return AccessAnalytics{}, fmt.Errorf("query flagged commands for analytics: %w", qErr)
	}
	defer rows.Close()
	for rows.Next() {
		var ts string
		if scanErr := rows.Scan(&ts); scanErr != nil {
			return AccessAnalytics{}, fmt.Errorf("scan flagged command timestamp: %w", scanErr)
		}
		if parsed, pErr := store.ParseTime(ts); pErr == nil {
			if idx, ok := bucketIdx[dayOf(parsed)]; ok {
				out.Daily[idx].FlaggedCommands++
				out.FlaggedCommandsInWindow++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return AccessAnalytics{}, fmt.Errorf("iterate flagged commands for analytics: %w", err)
	}

	if len(latencies) > 0 {
		sort.Float64s(latencies)
		var sum float64
		for _, v := range latencies {
			sum += v
		}
		out.ApprovalLatencyMeanSeconds = round1(sum / float64(len(latencies)))
		mid := len(latencies) / 2
		if len(latencies)%2 == 1 {
			out.ApprovalLatencyMedianSeconds = round1(latencies[mid])
		} else {
			out.ApprovalLatencyMedianSeconds = round1((latencies[mid-1] + latencies[mid]) / 2)
		}
	}

	for _, st := range targetAgg {
		out.TopTargets = append(out.TopTargets, *st)
	}
	sort.Slice(out.TopTargets, func(i, j int) bool {
		scoreI := out.TopTargets[i].SessionCount*2 + out.TopTargets[i].RequestCount
		scoreJ := out.TopTargets[j].SessionCount*2 + out.TopTargets[j].RequestCount
		if scoreI != scoreJ {
			return scoreI > scoreJ
		}
		return out.TopTargets[i].TargetName < out.TopTargets[j].TargetName
	})
	if len(out.TopTargets) > 5 {
		out.TopTargets = out.TopTargets[:5]
	}

	for _, st := range principalAgg {
		out.TopPrincipals = append(out.TopPrincipals, *st)
	}
	sort.Slice(out.TopPrincipals, func(i, j int) bool {
		scoreI := out.TopPrincipals[i].SessionCount*2 + out.TopPrincipals[i].RequestCount
		scoreJ := out.TopPrincipals[j].SessionCount*2 + out.TopPrincipals[j].RequestCount
		if scoreI != scoreJ {
			return scoreI > scoreJ
		}
		return out.TopPrincipals[i].UserEmail < out.TopPrincipals[j].UserEmail
	})
	if len(out.TopPrincipals) > 5 {
		out.TopPrincipals = out.TopPrincipals[:5]
	}

	return out, nil
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
