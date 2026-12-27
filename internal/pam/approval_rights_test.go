package pam_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Each test states what should happen, so a failure shows the fault.

func inputOf(t pam.Target) pam.TargetInput {
	return pam.TargetInput{Name: t.Name, Protocol: t.Protocol, Hostname: t.Hostname, Port: t.Port, Environment: t.Environment, EAMTier: t.EAMTier,
		CredentialID: t.CredentialID, AllowedPrincipals: t.AllowedPrincipals, MaxDurationMinutes: t.MaxDurationMinutes, ApprovalsRequired: t.ApprovalsRequired}
}

// An account that was taken over signs off, is suspended, and then a second person approves. Only one person who is
// still trusted has approved.
func TestSignOffOfSomeoneWhoLostTheirRightsDoesNotCount(t *testing.T) {
	for name, takeAway := range map[string]func(approverSetup, *auth.User, pam.Target) error{
		"suspended": func(s approverSetup, who *auth.User, _ pam.Target) error {
			off := false
			_, err := s.auth.UpdateUser(context.Background(), s.admin, "", who.ID, nil, &off)
			return err
		},
		"demoted": func(s approverSetup, who *auth.User, _ pam.Target) error {
			role := auth.RoleOperator
			_, err := s.auth.UpdateUser(context.Background(), s.admin, "", who.ID, &role, nil)
			return err
		},
		"taken off the target's list": func(s approverSetup, _ *auth.User, tgt pam.Target) error {
			in, list := inputOf(tgt), "bob@acme.au, carl@acme.au"
			in.Approvers = &list
			_, err := s.pam.UpdateTarget(context.Background(), s.admin, "", tgt.ID, in)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, ctx := newApproverSetup(t), context.Background()
			list := "mal@acme.au, bob@acme.au, carl@acme.au"
			tgt := s.target("syd-dc-01", func(in *pam.TargetInput) { in.ApprovalsRequired, in.Approvers = 2, &list })
			alice, mal, bob := s.local("alice@acme.au", auth.RoleOperator), s.local("mal@acme.au", auth.RoleApprover), s.local("bob@acme.au", auth.RoleApprover)
			req := s.ask(alice, tgt)
			if got, err := s.pam.ApproveRequest(ctx, mal, "", req.ID, ""); err != nil || got.Status != pam.RequestPending {
				t.Fatalf("first sign-off: %s, %v", got.Status, err)
			}
			if err := takeAway(s, mal, tgt); err != nil {
				t.Fatal(err)
			}
			got, err := s.pam.ApproveRequest(ctx, bob, "", req.ID, "")
			if err != nil {
				t.Fatal(err)
			}
			if got.Status == pam.RequestApproved {
				_, _, connectErr := s.pam.ValidateActiveGrant(ctx, req.ID, alice.ID)
				t.Errorf("approved with one sign-off that still stands (connecting: %v)", connectErr)
			}
		})
	}
}

func TestOnePersonCannotExtendWhatNeededTwo(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	tgt := s.target("syd-dc-01", func(in *pam.TargetInput) { in.ApprovalsRequired, in.MaxDurationMinutes = 2, 120 })
	alice, bob, carl := s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover), s.local("carl@acme.au", auth.RoleApprover)
	req := s.ask(alice, tgt) // 15 minutes
	for _, who := range []*auth.User{bob, carl} {
		if _, err := s.pam.ApproveRequest(ctx, who, "", req.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, minutes := range []int{60, 45} {
		if got, _, err := s.pam.ExtendGrant(ctx, bob, "", req.ID, minutes, ""); err == nil {
			t.Errorf("one person extended access that needed two, now %d minutes instead of 15", got.DurationMinutes)
		}
	}
}

func TestApprovalDoesNotFollowATargetToAnotherHost(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	alice, bob := s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover)
	tgt := s.target("syd-test-01", func(in *pam.TargetInput) {})
	req := s.ask(alice, tgt)
	if _, err := s.pam.ApproveRequest(ctx, bob, "", req.ID, "Test server, fine"); err != nil {
		t.Fatal(err)
	}
	in := inputOf(tgt)
	in.Hostname, in.EAMTier, in.Environment, in.ApprovalsRequired = "dc-01.acme.au", 0, pam.EnvProduction, 2
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
		t.Fatal(err)
	}
	if _, now, err := s.pam.ValidateActiveGrant(ctx, req.ID, alice.ID); err == nil {
		t.Errorf("access approved by one person for %s now opens %s, a Tier %d target that needs %d approvals", tgt.Hostname, now.Hostname, now.EAMTier, now.ApprovalsRequired)
	}
}

func TestWaitingRequestFollowsStricterApproval(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	alice, bob := s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover)
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) {})
	req := s.ask(alice, tgt)
	in := inputOf(tgt)
	in.ApprovalsRequired = 2
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
		t.Fatal(err)
	}
	if got, err := s.pam.ApproveRequest(ctx, bob, "", req.ID, ""); err == nil && got.Status == pam.RequestApproved {
		t.Error("one approval was enough for a target that needs two")
	}
}

func TestImportLogsWhatChanged(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	list := "bob@acme.au"
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.Approvers = &list })
	in, none, off := inputOf(tgt), "", false
	in.Hostname, in.Approvers, in.RequireApproval = "203.0.113.66", &none, &off
	if _, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", []pam.TargetInput{in}, false); err != nil {
		t.Fatal(err)
	}
	events, err := s.audit.Query(ctx, audit.QueryFilter{Action: "target.updated", Limit: 5}, false)
	if err != nil || len(events) != 1 {
		t.Fatalf("events: %+v, %v", events, err)
	}
	for _, want := range []string{`"hostname":["10.0.1.50","203.0.113.66"]`, `"approvers":["bob@acme.au",""]`, `"require_approval":["true","false"]`} {
		if !strings.Contains(events[0].DetailsJSON, want) {
			t.Errorf("%s is missing: %s", want, events[0].DetailsJSON)
		}
	}
}

func TestNewTargetWithoutApprovalIsVisibleInTheLog(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	off := false
	s.target("syd-db-01", func(in *pam.TargetInput) { in.RequireApproval = &off })
	events, err := s.audit.Query(ctx, audit.QueryFilter{Action: "target.created", Limit: 1}, false)
	if err != nil || len(events) != 1 {
		t.Fatalf("events: %+v, %v", events, err)
	}
	raw, _ := json.Marshal(events[0].Details)
	for _, want := range []string{"10.0.1.50", "require_approval"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("target.created does not have %q: %s", want, raw)
		}
	}
}

// failAudit makes every write to the audit log fail, as a full disk or a database that stays busy would.
func failAudit(t *testing.T, st *store.Store) {
	t.Helper()
	if _, err := st.DB().Exec(`CREATE TRIGGER audit_fails BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalIsNotGivenIfItCannotBeLogged(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "rights.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.NewLogger(st, nil)
	svc := pam.NewService(st, log, false, make([]byte, 32))
	admin := &auth.User{ID: "admin", Email: "admin@acme.au", Role: auth.RoleAdmin, Enabled: true}
	alice := &auth.User{ID: "alice", Email: "alice@acme.au", Role: auth.RoleOperator, Enabled: true}
	for _, u := range []*auth.User{admin, alice} {
		if _, err := st.DB().Exec(`INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES (?, ?, '', ?, 'local', '', '')`, u.ID, u.Email, u.Role); err != nil {
			t.Fatal(err)
		}
	}
	tgt, err := svc.CreateTarget(ctx, admin, "", pam.TargetInput{Name: "syd-db-01", Protocol: pam.ProtocolSSH, Hostname: "10.0.1.50", EAMTier: 1})
	if err != nil {
		t.Fatal(err)
	}
	req, err := svc.CreateRequest(ctx, alice, "", pam.CreateRequestInput{TargetID: tgt.ID, DurationMinutes: 15, Reason: "Planned failover check", TicketRef: "CHG-1"})
	if err != nil {
		t.Fatal(err)
	}
	failAudit(t, st)
	got, err := svc.ApproveRequest(ctx, admin, "", req.ID, "")
	if err != nil {
		return // refused, as it should be
	}
	_, _, connectErr := svc.ValidateActiveGrant(ctx, req.ID, alice.ID)
	events, _ := log.Query(ctx, audit.QueryFilter{Action: "access.approved", Limit: 5}, false)
	t.Errorf("the request is %s, the operator can connect (%v), no error was returned, and the log has %d approval events", got.Status, connectErr, len(events))
}

// startsDuringKill stands in for someone who connects while a target is being deleted.
type startsDuringKill struct {
	start  func()
	killed []string
}

func (k *startsDuringKill) KillSession(id, _, _ string, _ bool) bool {
	k.killed = append(k.killed, id)
	if k.start != nil {
		start := k.start
		k.start = nil
		start()
	}
	return true
}
func (k *startsDuringKill) KillByGrant(string, string, string, bool) int { return 0 }
func (k *startsDuringKill) KillAll(string, string) int                   { return 0 }

func TestDeletingATargetEndsSessionsThatAreJustStarting(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	off := false
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.RequireApproval = &off })
	alice := s.local("alice@acme.au", auth.RoleOperator)
	req := s.ask(alice, tgt)
	open := func(id string) {
		if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, alice.ID); err != nil {
			return // refused, as it should be
		}
		if _, err := s.pam.CreateSession(ctx, pam.PAMSession{ID: id, GrantID: req.ID, TargetID: tgt.ID, TargetName: tgt.Name, Protocol: tgt.Protocol,
			UserID: alice.ID, UserEmail: alice.Email, ExpiresAt: store.FormatTime(time.Now().Add(time.Hour))}); err != nil {
			t.Fatal(err)
		}
	}
	kill := &startsDuringKill{start: func() { open("second") }}
	s.pam.SetSessionTerminator(kill)
	open("first")
	if err := s.pam.DeleteTarget(ctx, s.admin, "", tgt.ID); err != nil {
		t.Fatal(err)
	}
	ses, err := s.pam.GetSession(ctx, "second")
	if err == nil && ses.Status == pam.SessionActive {
		t.Errorf("a session that started during the deletion is still open; ended: %v", kill.killed)
	}
}

// These three hold. They are here because they are the ones that would hurt most if they did not.
func TestRacesHold(t *testing.T) {
	s, ctx := newApproverSetup(t), context.Background()
	alice, bob, carl := s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover), s.local("carl@acme.au", auth.RoleApprover)
	atOnce := func(fns ...func()) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, fn := range fns {
			wg.Go(func() { <-start; fn() })
		}
		close(start)
		wg.Wait()
	}
	two := s.target("needs-two", func(in *pam.TargetInput) { in.ApprovalsRequired = 2 })
	one := s.target("needs-one", func(in *pam.TargetInput) { in.MaxDurationMinutes = 480 })
	for range 15 {
		req := s.ask(alice, two)
		approve := func() { _, _ = s.pam.ApproveRequest(ctx, bob, "", req.ID, "") }
		atOnce(approve, approve, approve, approve, approve)
		if got, _ := s.pam.GetRequest(ctx, req.ID); got.Status != pam.RequestPending || got.ApprovalsCount != 1 {
			t.Fatalf("one person at once: %s with %d", got.Status, got.ApprovalsCount)
		}

		req = s.ask(alice, one)
		var approved, denied error
		atOnce(func() { _, approved = s.pam.ApproveRequest(ctx, bob, "", req.ID, "") }, func() { _, denied = s.pam.DenyRequest(ctx, carl, "", req.ID, "") })
		if got, _ := s.pam.GetRequest(ctx, req.ID); (approved == nil) == (denied == nil) || (got.Status == pam.RequestApproved) != (approved == nil) {
			t.Fatalf("approve and deny at once: %s, %v, %v", got.Status, approved, denied)
		}

		req = s.ask(alice, one)
		if _, err := s.pam.ApproveRequest(ctx, bob, "", req.ID, ""); err != nil {
			t.Fatal(err)
		}
		extend := func() { _, _, _ = s.pam.ExtendGrant(ctx, bob, "", req.ID, 5, "") }
		var revoked error
		atOnce(extend, extend, func() { _, _, revoked = s.pam.RevokeGrant(ctx, carl, "", req.ID, "") }, extend, extend)
		if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, alice.ID); revoked != nil || err == nil {
			t.Fatalf("revoke and extend at once: %v, and connecting gives %v", revoked, err)
		}
	}
}

// Only some changes make a target another system. The others must not disturb the people who are using it.
func TestWhichChangesEndAnApproval(t *testing.T) {
	on := true
	for name, c := range map[string]struct {
		change func(*pam.TargetInput)
		ends   bool
	}{
		"description":              {func(in *pam.TargetInput) { in.Description = "Billing database" }, false},
		"tags":                     {func(in *pam.TargetInput) { in.Tags = []string{"billing"} }, false},
		"a longer limit":           {func(in *pam.TargetInput) { in.MaxDurationMinutes = 90 }, false},
		"a less strict tier":       {func(in *pam.TargetInput) { in.EAMTier = 2 }, false},
		"a ticket is needed":       {func(in *pam.TargetInput) { in.RequireTicket = &on }, false},
		"host":                     {func(in *pam.TargetInput) { in.Hostname = "10.0.1.51" }, true},
		"port":                     {func(in *pam.TargetInput) { in.Port = 2222 }, true},
		"tier":                     {func(in *pam.TargetInput) { in.EAMTier = 0 }, true},
		"production":               {func(in *pam.TargetInput) { in.Environment = pam.EnvProduction }, true},
		"two approvals":            {func(in *pam.TargetInput) { in.ApprovalsRequired = 2 }, true},
		"copying files":            {func(in *pam.TargetInput) { in.Metadata = map[string]string{"file_transfer": "both"} }, true},
		"copying files, still off": {func(in *pam.TargetInput) { in.Metadata = map[string]string{"file_transfer": "off", "owner": "billing"} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, ctx := newApproverSetup(t), context.Background()
			kill := &startsDuringKill{}
			s.pam.SetSessionTerminator(kill)
			alice, bob := s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover)
			tgt := s.target("syd-db-01", func(*pam.TargetInput) {})
			approved, waiting := s.ask(alice, tgt), s.ask(alice, tgt)
			if _, err := s.pam.ApproveRequest(ctx, bob, "", approved.ID, ""); err != nil {
				t.Fatal(err)
			}
			in := inputOf(tgt)
			c.change(&in)
			got, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in)
			if err != nil {
				t.Fatal(err)
			}
			_, _, connect := s.pam.ValidateActiveGrant(ctx, approved.ID, alice.ID)
			if ended := connect != nil; ended != c.ends || (got.ApprovalsEnded == 1) != c.ends {
				t.Errorf("connecting: %v, approvals ended: %d", connect, got.ApprovalsEnded)
			}
			if req, _ := s.pam.GetRequest(ctx, waiting.ID); req.Status != pam.RequestPending {
				t.Errorf("the waiting request is %s", req.Status)
			}
			events, err := s.audit.Query(ctx, audit.QueryFilter{Action: "access.revoked", Limit: 5}, false)
			if err != nil || (len(events) == 1) != c.ends || c.ends && events[0].Details["requester_email"] != alice.Email {
				t.Errorf("events about ended access: %+v, %v", events, err)
			}
			if ver, err := s.audit.VerifyChain(ctx); err != nil || !ver.Valid {
				t.Errorf("the audit log: %+v, %v", ver, err)
			}
		})
	}
}
