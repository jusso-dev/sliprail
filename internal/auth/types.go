package auth

import (
	"context"
)

// Role defines a Sliprail RBAC role.
type Role string

const (
	RoleOperator Role = "operator"
	RoleApprover Role = "approver"
	RoleAuditor  Role = "auditor"
	RoleAdmin    Role = "admin"
)

// User represents an authenticated Sliprail principal.
type User struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	DisplayName     string `json:"display_name"`
	Role            Role   `json:"role"`
	AuthProvider    string `json:"auth_provider"`
	ExternalSubject string `json:"external_subject,omitempty"`
	TenantID        string `json:"tenant_id,omitempty"`
	// Groups are the groups and app roles that the identity provider sent at the last sign-in. Local accounts have none.
	Groups             []string `json:"groups,omitempty"`
	Enabled            bool     `json:"enabled"`
	TOTPEnabled        bool     `json:"totp_enabled"`
	FailedLoginCount   int      `json:"failed_login_count,omitempty"`
	LockedUntil        string   `json:"locked_until,omitempty"`
	Locked             bool     `json:"locked,omitempty"`
	ActiveAuthSessions int      `json:"active_auth_sessions"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
	LastLoginAt        string   `json:"last_login_at,omitempty"`

	AccessValidatedAt    string         `json:"access_validated_at,omitempty"`
	AccessValidatedBy    string         `json:"access_validated_by,omitempty"`
	AccessValidationNote string         `json:"access_validation_note,omitempty"`
	DisabledReason       DisabledReason `json:"disabled_reason,omitempty"`
}

func (u *User) CanApprove() bool {
	return u != nil && (u.Role == RoleApprover || u.Role == RoleAdmin)
}

func (u *User) CanKillSessions() bool {
	return u != nil && (u.Role == RoleApprover || u.Role == RoleAdmin)
}

func (u *User) CanManageInventory() bool {
	return u != nil && u.Role == RoleAdmin
}

func (u *User) CanViewAudit() bool {
	return u != nil && (u.Role == RoleAuditor || u.Role == RoleApprover || u.Role == RoleAdmin)
}

func (u *User) CanExportCompliance() bool {
	return u != nil && (u.Role == RoleAuditor || u.Role == RoleAdmin)
}

func (u *User) HasAnyRole(roles ...Role) bool {
	if u == nil {
		return false
	}
	for _, r := range roles {
		if u.Role == r {
			return true
		}
	}
	return false
}

type userContextKey struct{}

// WithUser returns a child context carrying the authenticated user.
func WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, userContextKey{}, u)
}

// UserFromContext extracts the authenticated user from a request context.
func UserFromContext(ctx context.Context) *User {
	u, _ := ctx.Value(userContextKey{}).(*User)
	return u
}
