package pam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
)

// ErrPrincipalNotAllowed indicates the requesting operator is outside the target's permitted principal allowlist.
var ErrPrincipalNotAllowed = errors.New("you are not on the list of people who can ask for this target")

// ErrNotTargetApprover indicates that a target names its approvers, and the person is not one of them.
var ErrNotTargetApprover = errors.New("only the approvers of this target can decide on it")

// ErrExtensionNeedsTwo stops one person from extending access that two had to approve.
var ErrExtensionNeedsTwo = errors.New("two people had to approve this access, so nobody can extend it alone; make a new request instead")

const (
	groupPrefix        = "group:"
	maxPrincipals      = 200
	maxPrincipalLength = 254
)

// NormaliseAllowedPrincipals checks and tidies the list of people who can ask for a target. An empty list means
// everyone who can sign in.
func NormaliseAllowedPrincipals(raw string) (string, error) {
	return normalisePrincipals("allowed_principals", raw)
}

// NormaliseApprovers checks and tidies the list of people who decide on a target. An empty list means everyone with
// the approver or administrator role.
func NormaliseApprovers(raw string) (string, error) {
	return normalisePrincipals("approvers", raw)
}

// normalisePrincipals reads a list separated by commas, semicolons, or line breaks. Each entry is an email address, a
// whole domain such as "*@sre.acme.au", or a group from the identity provider such as "group:Database Admins".
func normalisePrincipals(field, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ';'
	})
	if len(parts) > maxPrincipals {
		return "", fmt.Errorf("%s cannot have more than %d entries", field, maxPrincipals)
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		entry := strings.ToLower(strings.TrimSpace(p))
		if entry == "" {
			continue
		}
		if err := checkPrincipal(entry); err != nil {
			return "", fmt.Errorf("%s: %q %w", field, p, err)
		}
		if strings.HasPrefix(entry, groupPrefix) { // the name keeps its capitals, which only matter to people
			entry = groupPrefix + strings.Join(strings.Fields(strings.TrimSpace(p)[len(groupPrefix):]), " ")
		}
		if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, entry) }) {
			out = append(out, entry)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%s has separators but no entries; leave it empty for no limit", field)
	}
	return strings.Join(out, ", "), nil
}

func checkPrincipal(entry string) error {
	if utf8.RuneCountInString(entry) > maxPrincipalLength || containsControlRune(entry) {
		return errors.New("is too long or has control characters")
	}
	if name, ok := strings.CutPrefix(entry, groupPrefix); ok {
		if strings.TrimSpace(name) == "" {
			return errors.New("needs the name or ID of a group after \"group:\"")
		}
		return nil
	}
	local, domain, ok := strings.Cut(entry, "@")
	switch {
	case !ok || local == "" || domain == "" || strings.Contains(domain, "@") || strings.ContainsAny(entry, " \t"):
		return errors.New("is not an email address, *@domain, or group:name")
	case strings.Contains(domain, "*") || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, ".."):
		return errors.New("does not have a valid domain")
	case strings.Contains(local, "*") && local != "*":
		return errors.New("can use * only for a whole domain, as in *@example.com.au")
	}
	return nil
}

// IsPrincipalAllowed reports whether a list names a person, by their email address, its domain, or one of their
// identity provider groups. An empty list has no limit.
func IsPrincipalAllowed(list, email string, groups ...string) bool {
	if strings.TrimSpace(list) == "" {
		return true
	}
	if containsControlRune(email) {
		return false
	}
	email = strings.ToLower(strings.TrimSpace(email))
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || strings.Contains(email, " ") {
		return false
	}
	for _, part := range strings.Split(list, ",") {
		entry := strings.ToLower(strings.TrimSpace(part))
		if name, isGroup := strings.CutPrefix(entry, groupPrefix); isGroup {
			if slices.ContainsFunc(groups, func(g string) bool { return strings.EqualFold(strings.Join(strings.Fields(g), " "), name) }) {
				return true
			}
			continue
		}
		if entry != "" && (entry == email || entry == "*@"+domain) {
			return true
		}
	}
	return false
}

// approversNeeded reports a list that can never give enough approvals, because it names too few people.
func approversNeeded(list string, approvals int) error {
	if list == "" || strings.Contains(list, groupPrefix) || strings.Contains(list, "*@") {
		return nil
	}
	if n := strings.Count(list, ",") + 1; n < approvals {
		return fmt.Errorf("this target needs %d approvals, so name at least %d approvers", approvals, approvals)
	}
	return nil
}

// requesterAllowed reports whether the person who asked for access is still on the target's list. Their groups are
// the ones from their last sign-in, not from when they asked.
func (s *Service) requesterAllowed(ctx context.Context, target Target, req AccessRequest) bool {
	return IsPrincipalAllowed(target.AllowedPrincipals, req.RequesterEmail, s.groupsOf(ctx, req.RequesterID)...)
}

// groupsOf returns the identity provider groups that a person had at their last sign-in. If they cannot be read, there
// are none, so a list of groups lets nobody in.
func (s *Service) groupsOf(ctx context.Context, userID string) []string {
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT idp_groups FROM users WHERE id = ?`, userID).Scan(&raw); err != nil {
		return nil
	}
	var groups []string
	_ = json.Unmarshal([]byte(raw), &groups)
	return groups
}

// checkApprover refuses a decision by someone who is not one of the target's approvers, and logs the attempt.
func (s *Service) checkApprover(ctx context.Context, reviewer *auth.User, clientIP string, req AccessRequest, action string) error {
	if IsPrincipalAllowed(req.Approvers, reviewer.Email, reviewer.Groups...) {
		return nil
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     action,
			Outcome:    "refused",
			Severity:   "medium",
			ActorID:    reviewer.ID,
			ActorEmail: reviewer.Email,
			ActorRole:  string(reviewer.Role),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     "not_an_approver_of_this_target",
			Details:    map[string]any{"approvers": req.Approvers},
		})
	}
	return ErrNotTargetApprover
}

// CanDecide reports whether a person can approve or deny a request now, or give approved access more time.
func (s *Service) CanDecide(viewer *auth.User, req AccessRequest) bool {
	switch {
	case !viewer.CanApprove() || req.RequesterID == viewer.ID && !s.allowSelfApproval || !IsPrincipalAllowed(req.Approvers, viewer.Email, viewer.Groups...):
		return false
	case req.Status == RequestPending && len(req.Approvals) >= max(req.ApprovalsRequired, 1):
		return true // somebody had lost the right to approve. If they have it again, one more click counts them all
	case req.Status == RequestPending:
		return !slices.ContainsFunc(req.Approvals, func(a RequestApproval) bool { return a.ReviewerID == viewer.ID })
	}
	return req.Status == RequestApproved && !req.IsBreakGlass && req.ApprovalsRequired < 2
}

// ValidatePrincipalAccess enforces target.AllowedPrincipals and logs a high-severity
// access.principal_denied audit event whenever an operator outside scope attempts access.
func (s *Service) ValidatePrincipalAccess(ctx context.Context, target Target, user *auth.User, grantID, clientIP string) error {
	if strings.TrimSpace(target.AllowedPrincipals) == "" {
		return nil
	}
	email := ""
	var groups []string
	if user != nil {
		email, groups = user.Email, user.Groups
	}
	if IsPrincipalAllowed(target.AllowedPrincipals, email, groups...) {
		return nil
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.principal_denied",
			Outcome:    "refused",
			Severity:   "high",
			ActorID:    actorID(user),
			ActorEmail: actorEmail(user),
			ActorRole:  actorRole(user),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    grantID,
			ClientIP:   clientIP,
			Reason:     "Principal is outside target's permitted operator allowlist",
			Details: map[string]any{
				"allowed_principals": target.AllowedPrincipals,
			},
		})
	}
	return fmt.Errorf("%w: %s is not listed in allowed principals for %s", ErrPrincipalNotAllowed, email, target.Name)
}
