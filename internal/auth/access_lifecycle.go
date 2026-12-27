package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

// DisabledReason records why an account is disabled.
type DisabledReason string

const (
	DisabledByAdministrator     DisabledReason = "administrator"
	DisabledForInactivity       DisabledReason = "inactivity"
	DisabledRevalidationOverdue DisabledReason = "revalidation_overdue"
)

// lifecycleActor is the audit identity used when Sliprail itself suspends an account.
const lifecycleActor = "system:access-lifecycle"

const (
	inactivityWarningDays   = 14
	revalidationWarningDays = 30
	accessReviewNoteMin     = 10
	accessReviewNoteMax     = 500
	accessReviewBatchMax    = 200
)

// ErrAccessSuspended reports a sign-in refused because privileged access lapsed.
// It wraps ErrAccountDisabled so existing callers keep treating it as a disabled account.
var ErrAccessSuspended = fmt.Errorf("%w: access lapsed and must be revalidated by an administrator", ErrAccountDisabled)

// AccessReviewState summarises where an account sits against the access policy.
type AccessReviewState string

const (
	AccessCurrent   AccessReviewState = "current"
	AccessDueSoon   AccessReviewState = "due_soon"
	AccessOverdue   AccessReviewState = "overdue"
	AccessSuspended AccessReviewState = "suspended"
	AccessDisabled  AccessReviewState = "disabled"
)

// AccessPolicy holds the day limits applied to privileged access. Zero turns a limit off.
type AccessPolicy struct {
	InactivityDays   int `json:"inactivity_days"`
	RevalidationDays int `json:"revalidation_days"`
}

// AccessReview is one account's position against the access policy.
type AccessReview struct {
	UserID         string            `json:"user_id"`
	Email          string            `json:"email"`
	DisplayName    string            `json:"display_name"`
	Role           Role              `json:"role"`
	AuthProvider   string            `json:"auth_provider"`
	Enabled        bool              `json:"enabled"`
	DisabledReason DisabledReason    `json:"disabled_reason,omitempty"`
	State          AccessReviewState `json:"state"`
	// LastSignInAt is empty for an account that has never signed in. InactiveDays then counts from creation.
	LastSignInAt      string `json:"last_sign_in_at,omitempty"`
	InactiveDays      int    `json:"inactive_days"`
	InactivityDueAt   string `json:"inactivity_due_at,omitempty"`
	ValidatedAt       string `json:"validated_at"`
	ValidatedBy       string `json:"validated_by,omitempty"`
	ValidationNote    string `json:"validation_note,omitempty"`
	RevalidationDueAt string `json:"revalidation_due_at,omitempty"`
	// ActiveAPITokens counts automation tokens that stop working if this account is suspended.
	ActiveAPITokens     int  `json:"active_api_tokens,omitempty"`
	InactivityOverdue   bool `json:"inactivity_overdue,omitempty"`
	RevalidationOverdue bool `json:"revalidation_overdue,omitempty"`
	// OverdueFor is the reason that would be recorded if the account were suspended now.
	OverdueFor DisabledReason `json:"overdue_for,omitempty"`
	// SoleAdmin marks an administrator with no working alternative, who is never suspended automatically.
	SoleAdmin bool `json:"sole_admin,omitempty"`

	clockStart string // when the inactivity period began
}

// AccessReviewSummary counts accounts by review state.
type AccessReviewSummary struct {
	Total     int `json:"total"`
	Current   int `json:"current"`
	DueSoon   int `json:"due_soon"`
	Overdue   int `json:"overdue"`
	Suspended int `json:"suspended"`
	Disabled  int `json:"disabled"`
}

// AccessReviewReport is the full access review for every account.
type AccessReviewReport struct {
	Policy  AccessPolicy        `json:"policy"`
	Summary AccessReviewSummary `json:"summary"`
	Reviews []AccessReview      `json:"reviews"`
}

// AccessPolicy returns the configured inactivity and revalidation limits.
func (s *Service) AccessPolicy() AccessPolicy {
	return AccessPolicy{
		InactivityDays:   s.cfg.AccessInactivityDays,
		RevalidationDays: s.cfg.AccessRevalidationDays,
	}
}

// inactivityStart returns when the inactivity period began: the last sign-in, or a later revalidation.
func inactivityStart(u *User) time.Time {
	latest := lastValidated(u)
	if t, err := store.ParseTime(u.LastLoginAt); err == nil && t.After(latest) {
		latest = t
	}
	return latest
}

// lastValidated returns when access was last confirmed, falling back to account creation.
func lastValidated(u *User) time.Time {
	created, _ := store.ParseTime(u.CreatedAt)
	validated, err := store.ParseTime(u.AccessValidatedAt)
	if err != nil || validated.Before(created) {
		return created
	}
	return validated
}

func assessAccess(u *User, policy AccessPolicy, now time.Time) AccessReview {
	start := inactivityStart(u)
	validated := lastValidated(u)
	lastSeen, _ := store.ParseTime(u.LastLoginAt)
	if lastSeen.IsZero() {
		lastSeen, _ = store.ParseTime(u.CreatedAt)
	}
	r := AccessReview{
		UserID:         u.ID,
		Email:          u.Email,
		DisplayName:    u.DisplayName,
		Role:           u.Role,
		AuthProvider:   u.AuthProvider,
		Enabled:        u.Enabled,
		DisabledReason: u.DisabledReason,
		State:          AccessCurrent,
		LastSignInAt:   u.LastLoginAt,
		InactiveDays:   max(0, int(now.Sub(lastSeen).Hours()/24)),
		clockStart:     store.FormatTime(start),
		ValidatedAt:    store.FormatTime(validated),
		ValidatedBy:    u.AccessValidatedBy,
		ValidationNote: u.AccessValidationNote,
	}

	check := func(days, warningDays int, from time.Time, reason DisabledReason, overdue *bool) string {
		if days <= 0 {
			return ""
		}
		due := from.AddDate(0, 0, days)
		switch {
		case !now.Before(due):
			r.State = AccessOverdue
			r.OverdueFor = reason
			*overdue = u.Enabled
		case r.State == AccessCurrent && !now.Before(due.AddDate(0, 0, -min(warningDays, days/2))):
			r.State = AccessDueSoon
		}
		return store.FormatTime(due)
	}
	r.RevalidationDueAt = check(policy.RevalidationDays, revalidationWarningDays, validated, DisabledRevalidationOverdue, &r.RevalidationOverdue)
	r.InactivityDueAt = check(policy.InactivityDays, inactivityWarningDays, start, DisabledForInactivity, &r.InactivityOverdue)

	if !u.Enabled {
		r.OverdueFor = ""
		r.State = AccessDisabled
		if u.DisabledReason == DisabledForInactivity || u.DisabledReason == DisabledRevalidationOverdue {
			r.State = AccessSuspended
		}
	}
	return r
}

// ReviewStoredAccess runs the access review directly against a store, for offline diagnostics.
func ReviewStoredAccess(ctx context.Context, st *store.Store, cfg *config.Config) (AccessReviewReport, error) {
	return (&Service{db: st.DB(), cfg: cfg, now: store.NowUTC}).ReviewAccess(ctx)
}

// ReviewAccess reports every account against the inactivity and revalidation limits.
func (s *Service) ReviewAccess(ctx context.Context) (AccessReviewReport, error) {
	users, err := s.ListUsers(ctx)
	if err != nil {
		return AccessReviewReport{}, err
	}
	report := AccessReviewReport{Policy: s.AccessPolicy(), Reviews: make([]AccessReview, 0, len(users))}
	now := store.NowUTC()
	tokens, err := s.activeTokenCounts(ctx, now)
	if err != nil {
		return AccessReviewReport{}, err
	}
	for i := range users {
		r := assessAccess(&users[i], report.Policy, now)
		r.ActiveAPITokens = tokens[r.UserID]
		r.SoleAdmin = r.Enabled && r.Role == RoleAdmin && !s.hasWorkingAlternative(users, &users[i], now)
		report.Reviews = append(report.Reviews, r)
		report.Summary.Total++
		switch r.State {
		case AccessCurrent:
			report.Summary.Current++
		case AccessDueSoon:
			report.Summary.DueSoon++
		case AccessOverdue:
			report.Summary.Overdue++
		case AccessSuspended:
			report.Summary.Suspended++
		case AccessDisabled:
			report.Summary.Disabled++
		}
	}
	return report, nil
}

// recentSignInCutoff is the oldest sign-in that still shows an administrator can use their account.
func (s *Service) recentSignInCutoff(now time.Time) string {
	days := s.cfg.AccessInactivityDays
	if days <= 0 {
		days = config.DefaultAccessInactivityDays
	}
	return store.FormatTime(now.AddDate(0, 0, -days))
}

// hasWorkingAlternative reports whether another enabled administrator has signed in recently, or more
// recently than this one. One who has never signed in does not count: suspending the only working
// administrator in their favour could lock everyone out. suspendAccess applies the same rule in SQL.
func (s *Service) hasWorkingAlternative(users []User, admin *User, now time.Time) bool {
	cutoff := s.recentSignInCutoff(now)
	for i := range users {
		o := &users[i]
		if o.ID != admin.ID && o.Enabled && o.Role == RoleAdmin && o.LastLoginAt != "" &&
			(o.LastLoginAt > cutoff || o.LastLoginAt > admin.LastLoginAt) {
			return true
		}
	}
	return false
}

func (s *Service) activeTokenCounts(ctx context.Context, now time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT created_by_id, COUNT(*) FROM api_tokens
		WHERE revoked_at = '' AND expires_at > ? GROUP BY created_by_id`, store.FormatTime(now))
	if err != nil {
		return nil, fmt.Errorf("count active API tokens: %w", err)
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("scan active API token count: %w", err)
		}
		counts[id] = n
	}
	return counts, rows.Err()
}

// EnforceAccessPolicy suspends every enabled account that has passed the inactivity or
// revalidation limit, and returns the accounts it suspended. An administrator with no working
// alternative is left enabled so an organisation cannot be locked out; they stay overdue in the review.
func (s *Service) EnforceAccessPolicy(ctx context.Context) ([]AccessReview, error) {
	report, err := s.ReviewAccess(ctx)
	if err != nil {
		return nil, err
	}
	overdue := make([]AccessReview, 0)
	for _, r := range report.Reviews {
		if r.State == AccessOverdue && !s.isActiveDemoPersona(r.Email) {
			overdue = append(overdue, r)
		}
	}
	// Suspend the longest-idle accounts first, so if every administrator has lapsed
	// the one left enabled is the most recently active.
	sort.SliceStable(overdue, func(i, j int) bool { return overdue[i].LastSignInAt < overdue[j].LastSignInAt })

	suspended := make([]AccessReview, 0, len(overdue))
	for _, r := range overdue {
		done, err := s.suspendAccess(ctx, r, "")
		if err != nil {
			return suspended, fmt.Errorf("suspend %s: %w", r.Email, err)
		}
		if done {
			suspended = append(suspended, r)
		}
	}
	return suspended, nil
}

// StartAccessPolicyMonitor enforces the access policy immediately and then on every interval.
func (s *Service) StartAccessPolicyMonitor(ctx context.Context, interval time.Duration) {
	run := func() {
		suspended, err := s.EnforceAccessPolicy(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("warning: access policy enforcement failed: %v", err)
		}
		if len(suspended) > 0 {
			log.Printf("access policy: suspended %d account(s) past the inactivity or revalidation limit", len(suspended))
		}
	}
	go func() {
		run()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				run()
			}
		}
	}()
}

// suspendAccess disables one lapsed account. It reports false when the account changed since it
// was assessed (for example a sign-in or revalidation) or is an administrator with no working alternative.
func (s *Service) suspendAccess(ctx context.Context, r AccessReview, clientIP string) (bool, error) {
	now := store.NowUTC()
	nowStr := store.FormatTime(now)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE users SET enabled = 0, disabled_reason = ?, updated_at = ?
		WHERE id = ? AND enabled = 1
			AND last_login_at <= ? AND access_validated_at <= ?
			AND (role != 'admin' OR EXISTS (
				SELECT 1 FROM users o
				WHERE o.id != users.id AND o.role = 'admin' AND o.enabled = 1 AND o.last_login_at != ''
					AND (o.last_login_at > ? OR o.last_login_at > users.last_login_at)))`,
		r.OverdueFor, nowStr, r.UserID, r.clockStart, r.ValidatedAt, s.recentSignInCutoff(now),
	)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, r.UserID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}

	reason := s.suspensionReason(r.OverdueFor)
	if s.onUserDisabled != nil {
		s.onUserDisabled(ctx, r.UserID, lifecycleActor, reason)
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "user.access_suspended",
			Outcome:    "success",
			Severity:   "high",
			ActorEmail: lifecycleActor,
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"target_user_id":    r.UserID,
				"target_user_email": r.Email,
				"target_user_role":  string(r.Role),
				"disabled_reason":   string(r.OverdueFor),
				"last_sign_in_at":   r.LastSignInAt,
				"validated_at":      r.ValidatedAt,
				"active_api_tokens": r.ActiveAPITokens,
			},
		})
	}
	return true, nil
}

func (s *Service) suspensionReason(reason DisabledReason) string {
	if reason == DisabledRevalidationOverdue {
		return fmt.Sprintf("Access not revalidated within %d days", s.cfg.AccessRevalidationDays)
	}
	return fmt.Sprintf("No sign-in for %d days", s.cfg.AccessInactivityDays)
}

// checkAccountUsable refuses sign-in for disabled accounts. It also suspends an account whose
// access lapsed since the last sweep, so an idle account cannot sign in to reset its own clock.
func (s *Service) checkAccountUsable(ctx context.Context, u *User, clientIP string) error {
	if !u.Enabled {
		if u.DisabledReason == DisabledForInactivity || u.DisabledReason == DisabledRevalidationOverdue {
			return ErrAccessSuspended
		}
		return ErrAccountDisabled
	}
	if s.isActiveDemoPersona(u.Email) {
		return nil
	}
	r := assessAccess(u, s.AccessPolicy(), store.NowUTC())
	if r.State != AccessOverdue {
		return nil
	}
	suspended, err := s.suspendAccess(ctx, r, clientIP)
	if err != nil {
		return fmt.Errorf("apply access policy: %w", err)
	}
	if suspended {
		return ErrAccessSuspended
	}
	return nil
}

// isActiveDemoPersona reports built-in personas on a demo deployment, which stay usable
// however long the demo has been idle.
func (s *Service) isActiveDemoPersona(email string) bool {
	if !s.cfg.DemoMode {
		return false
	}
	for _, p := range BuiltinDemoPersonas {
		if p.Email == email {
			return true
		}
	}
	return false
}

// RevalidateAccess confirms that each account still needs its access, restarting both clocks.
// Accounts suspended by the access policy are restored; accounts an administrator disabled are refused.
// Administrators cannot revalidate their own access. The whole batch succeeds or fails together.
func (s *Service) RevalidateAccess(ctx context.Context, actor *User, clientIP string, userIDs []string, note string) ([]User, error) {
	if actor == nil || actor.Role != RoleAdmin {
		return nil, errors.New("administrator privileges required")
	}
	note = strings.TrimSpace(note)
	if n := utf8.RuneCountInString(note); n < accessReviewNoteMin || n > accessReviewNoteMax {
		return nil, fmt.Errorf("note must be between %d and %d characters", accessReviewNoteMin, accessReviewNoteMax)
	}
	if hasAuthControlChar(note) {
		return nil, errors.New("note must not contain control characters")
	}
	if len(userIDs) == 0 || len(userIDs) > accessReviewBatchMax {
		return nil, fmt.Errorf("select between 1 and %d accounts", accessReviewBatchMax)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin access revalidation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := store.FormatTime(store.NowUTC())
	previous := make([]*User, 0, len(userIDs))
	seen := make(map[string]struct{}, len(userIDs))
	for _, id := range userIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if id == actor.ID {
			return nil, errors.New("another administrator must revalidate your own access")
		}
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("user not found")
		}
		if err != nil {
			return nil, fmt.Errorf("load user: %w", err)
		}
		if !u.Enabled && u.DisabledReason != DisabledForInactivity && u.DisabledReason != DisabledRevalidationOverdue {
			return nil, fmt.Errorf("%s was disabled by an administrator; enable the account instead", u.Email)
		}
		if err := markAccessValidated(ctx, tx, u.ID, actor.Email, note, nowStr); err != nil {
			return nil, err
		}
		previous = append(previous, u)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit access revalidation: %w", err)
	}

	out := make([]User, 0, len(previous))
	for _, u := range previous {
		if s.audit != nil {
			_, _ = s.audit.Record(ctx, audit.Entry{
				Action:     "user.access_revalidated",
				Outcome:    "success",
				Severity:   "medium",
				ActorID:    actor.ID,
				ActorEmail: actor.Email,
				ActorRole:  string(actor.Role),
				ClientIP:   clientIP,
				Reason:     note,
				Details: map[string]any{
					"target_user_id":        u.ID,
					"target_user_email":     u.Email,
					"target_user_role":      string(u.Role),
					"previous_validated_at": store.FormatTime(lastValidated(u)),
					"restored":              !u.Enabled,
				},
			})
		}
		updated, err := s.GetUserByID(ctx, u.ID)
		if err != nil {
			return nil, fmt.Errorf("reload user: %w", err)
		}
		out = append(out, *updated)
	}
	return out, nil
}

// markAccessValidated enables the account and restarts its inactivity and revalidation clocks.
func markAccessValidated(ctx context.Context, tx *sql.Tx, userID, actorEmail, note, nowStr string) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE users
		SET enabled = 1, disabled_reason = '', access_validated_at = ?, access_validated_by = ?,
			access_validation_note = ?, updated_at = ?
		WHERE id = ?`,
		nowStr, actorEmail, note, nowStr, userID,
	)
	if err != nil {
		return fmt.Errorf("record access validation: %w", err)
	}
	return nil
}
