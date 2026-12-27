package pam_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPrincipalListsAcceptGroups(t *testing.T) {
	list, err := pam.NormaliseApprovers("Bob@Acme.AU; group:  Database   Admins,group:6F1C-guid\ngroup:database admins")
	if err != nil || list != "bob@acme.au, group:Database Admins, group:6F1C-guid" {
		t.Fatalf("got %q, %v", list, err)
	}
	for _, c := range []struct {
		email  string
		groups []string
		want   bool
	}{
		{"bob@acme.au", nil, true},
		{"dana@acme.au", []string{"Staff", "Database Admins"}, true},
		{"dana@acme.au", []string{"6f1c-GUID"}, true},
		{"dana@acme.au", []string{"Database"}, false},
		{"dana@acme.au", []string{"group:database admins", "bob@acme.au", ""}, false}, // a group cannot stand in for a person
		{"dana@acme.au", nil, false},
		{"", []string{"Database Admins"}, false},
	} {
		if got := pam.IsPrincipalAllowed(list, c.email, c.groups...); got != c.want {
			t.Errorf("%s with %q: got %v", c.email, c.groups, got)
		}
	}
	for _, bad := range []string{"group:", "group: ", "group:a\x07b", "database admins", "groups:x", " , ; "} {
		if got, err := pam.NormaliseApprovers(bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
}

type approverSetup struct {
	*testing.T
	auth  *auth.Service
	pam   *pam.Service
	audit *audit.Logger
	admin *auth.User
}

func newApproverSetup(t *testing.T) approverSetup {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "approvers.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	log := audit.NewLogger(st, nil)
	s := approverSetup{T: t, audit: log, pam: pam.NewService(st, log, false, key),
		auth: auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, VaultKey: key}, log)}
	s.admin = s.local("admin@acme.au", auth.RoleAdmin)
	return s
}

func (s approverSetup) local(email string, role auth.Role) *auth.User {
	s.Helper()
	u, err := s.auth.CreateLocalUser(context.Background(), email, email, role, "Str0ngPass!2026")
	if err != nil {
		s.Fatal(err)
	}
	return u
}

// signIn is a sign-in through the identity provider, which says which groups the person is in now.
func (s approverSetup) signIn(email string, role auth.Role, groups ...string) *auth.User {
	s.Helper()
	u, _, _, err := s.auth.UpsertOIDCUser(context.Background(), auth.OIDCIdentity{Subject: "sub-" + email, Email: email, Role: role, Groups: groups}, "10.0.0.9", "test")
	if err != nil {
		s.Fatal(err)
	}
	return u
}

func (s approverSetup) target(name string, change func(*pam.TargetInput)) pam.Target {
	s.Helper()
	in := pam.TargetInput{Name: name, Protocol: pam.ProtocolSSH, Hostname: "10.0.1.50", Port: 22, Environment: pam.EnvStaging, EAMTier: 1, MaxDurationMinutes: 60}
	change(&in)
	tgt, err := s.pam.CreateTarget(context.Background(), s.admin, "10.0.0.1", in)
	if err != nil {
		s.Fatal(err)
	}
	return tgt
}

func (s approverSetup) ask(who *auth.User, tgt pam.Target) pam.AccessRequest {
	s.Helper()
	req, err := s.pam.CreateRequest(context.Background(), who, "10.0.0.5", pam.CreateRequestInput{TargetID: tgt.ID, DurationMinutes: 15, Reason: "Planned failover check"})
	if err != nil {
		s.Fatal(err)
	}
	return req
}

func TestOnlyTheApproversOfATargetDecide(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	list := "dba-lead@acme.au, group:Database Admins"
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.Approvers = &list })
	if tgt.Approvers != list {
		t.Fatalf("saved as %q", tgt.Approvers)
	}
	alice := s.local("alice@acme.au", auth.RoleOperator)
	lead := s.local("dba-lead@acme.au", auth.RoleApprover)
	other := s.local("bob@acme.au", auth.RoleApprover)
	dana := s.signIn("dana@acme.au", auth.RoleApprover, "Staff", "Database Admins")
	member := s.signIn("mel@acme.au", auth.RoleOperator, "Database Admins") // in the group, but not an approver

	req := s.ask(alice, tgt)
	for _, who := range []*auth.User{other, s.admin} {
		if _, err := s.pam.ApproveRequest(ctx, who, "10.0.0.6", req.ID, ""); !errors.Is(err, pam.ErrNotTargetApprover) {
			t.Errorf("%s approving: %v", who.Email, err)
		}
		if _, err := s.pam.DenyRequest(ctx, who, "10.0.0.6", req.ID, ""); !errors.Is(err, pam.ErrNotTargetApprover) {
			t.Errorf("%s denying: %v", who.Email, err)
		}
	}
	if _, err := s.pam.ApproveRequest(ctx, member, "10.0.0.6", req.ID, ""); !errors.Is(err, pam.ErrForbidden) {
		t.Errorf("a group must not give the approver role: %v", err)
	}
	for who, want := range map[*auth.User]bool{lead: true, dana: true, other: false, s.admin: false, member: false, alice: false} {
		if member == who {
			continue // operators do not see requests of others
		}
		listed, err := s.pam.ListRequests(ctx, who, "pending")
		if err != nil || len(listed) != 1 || listed[0].CanDecide != want || listed[0].Approvers != tgt.Approvers {
			t.Errorf("%s sees %+v, %v; want can_decide %v", who.Email, listed, err, want)
		}
		counts, err := s.pam.DashboardCounts(ctx, who)
		if wantCount := map[bool]int{true: 1}[want || who == alice]; err != nil || counts.PendingRequests != wantCount {
			t.Errorf("%s has %d requests waiting, want %d (%v)", who.Email, counts.PendingRequests, wantCount, err)
		}
	}
	if got, err := s.pam.ApproveRequest(ctx, dana, "10.0.0.6", req.ID, "ok"); err != nil || got.Status != pam.RequestApproved {
		t.Fatalf("a member of the group could not approve: %+v, %v", got, err)
	}
	if _, _, err := s.pam.ExtendGrant(ctx, other, "10.0.0.6", req.ID, 5, ""); !errors.Is(err, pam.ErrNotTargetApprover) {
		t.Errorf("extending: %v", err)
	}
	if _, _, err := s.pam.ExtendGrant(ctx, lead, "10.0.0.6", req.ID, 5, ""); err != nil {
		t.Errorf("extending: %v", err)
	}
	// Anyone with the role can still end access, because that is never the wrong way to be quick.
	if _, _, err := s.pam.RevokeGrant(ctx, other, "10.0.0.6", req.ID, "Suspicious"); err != nil {
		t.Errorf("revoking: %v", err)
	}
	refused := 0
	for _, action := range []string{"access.approved", "access.denied", "access.extended"} {
		events, err := s.audit.Query(ctx, audit.QueryFilter{Action: action, Outcome: "refused", Limit: 20}, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Reason == "not_an_approver_of_this_target" && e.GrantID == req.ID {
				refused++
			}
		}
	}
	if refused != 5 {
		t.Errorf("%d refused decisions are in the audit log, want 5", refused)
	}
}

// Leaving a group at the identity provider takes effect at the next sign-in, also for access that is already approved.
func TestLeavingAGroupEndsAccess(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	tgt := s.target("syd-db-02", func(in *pam.TargetInput) { in.AllowedPrincipals = "group:Database Admins" })
	bob := s.local("bob@acme.au", auth.RoleApprover)
	outsider := s.signIn("eve@acme.au", auth.RoleOperator, "Staff")
	if _, err := s.pam.CreateRequest(ctx, outsider, "10.0.0.5", pam.CreateRequestInput{TargetID: tgt.ID, DurationMinutes: 15, Reason: "Not in the group"}); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Fatalf("asking from outside the group: %v", err)
	}
	dana := s.signIn("dana@acme.au", auth.RoleOperator, "Database Admins")
	waiting, approved := s.ask(dana, tgt), s.ask(dana, s.target("syd-db-03", func(in *pam.TargetInput) { in.AllowedPrincipals = "group:Database Admins" }))
	if _, err := s.pam.ApproveRequest(ctx, bob, "10.0.0.6", approved.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.pam.ValidateActiveGrant(ctx, approved.ID, dana.ID); err != nil {
		t.Fatalf("a member could not connect: %v", err)
	}

	s.signIn("dana@acme.au", auth.RoleOperator, "Staff")
	if _, _, err := s.pam.ValidateActiveGrant(ctx, approved.ID, dana.ID); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Errorf("connecting after leaving the group: %v", err)
	}
	if _, err := s.pam.ApproveRequest(ctx, bob, "10.0.0.6", waiting.ID, ""); !errors.Is(err, pam.ErrPrincipalNotAllowed) {
		t.Errorf("approving after leaving the group: %v", err)
	}
	events, err := s.audit.Query(ctx, audit.QueryFilter{Action: "user.updated", Limit: 5}, false)
	if err != nil || len(events) != 1 || !strings.Contains(strings.Join(anyStrings(events[0].Details["groups_removed"]), " "), "Database Admins") {
		t.Errorf("the change of groups is not in the audit log: %+v, %v", events, err)
	}
}

func anyStrings(v any) (out []string) {
	list, _ := v.([]any)
	for _, item := range list {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func TestATargetNeedsEnoughApprovers(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	one, two := "bob@acme.au", "bob@acme.au, carol@acme.au"
	in := pam.TargetInput{Name: "syd-dc-01", Protocol: pam.ProtocolSSH, Hostname: "10.0.1.9", Port: 22, Environment: pam.EnvProduction, EAMTier: 1, ApprovalsRequired: 2, Approvers: &one}
	if _, err := s.pam.CreateTarget(ctx, s.admin, "10.0.0.1", in); err == nil || !strings.Contains(err.Error(), "at least 2 approvers") {
		t.Fatalf("one approver for two approvals: %v", err)
	}
	in.Approvers = &two
	tgt, err := s.pam.CreateTarget(ctx, s.admin, "10.0.0.1", in)
	if err != nil {
		t.Fatal(err)
	}
	// An older script that does not know the setting must not clear it.
	in.Approvers, in.ApprovalsRequired = nil, 0
	if tgt, err = s.pam.UpdateTarget(ctx, s.admin, "10.0.0.1", tgt.ID, in); err != nil || tgt.Approvers != two || tgt.ApprovalsRequired != 2 {
		t.Fatalf("after an update without the setting: %q, %d, %v", tgt.Approvers, tgt.ApprovalsRequired, err)
	}
	in.Approvers = &one
	if _, err = s.pam.UpdateTarget(ctx, s.admin, "10.0.0.1", tgt.ID, in); err == nil {
		t.Fatal("an update left one approver for two approvals")
	}
	bundle, err := s.pam.ExportTargetsBundle(ctx, "Acme")
	if err != nil || len(bundle.Targets) != 1 || bundle.Targets[0].Approvers == nil || *bundle.Targets[0].Approvers != two {
		t.Fatalf("export: %+v, %v", bundle.Targets, err)
	}
	none := ""
	in.Approvers = &none
	if tgt, err = s.pam.UpdateTarget(ctx, s.admin, "10.0.0.1", tgt.ID, in); err != nil || tgt.Approvers != "" {
		t.Fatalf("clearing: %q, %v", tgt.Approvers, err)
	}
}
