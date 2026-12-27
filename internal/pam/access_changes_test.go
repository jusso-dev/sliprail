package pam_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

type accessTest struct {
	approverSetup
	st     *store.Store
	broker *broker.Broker
	alice  *auth.User
	bob    *auth.User
}

func newAccessTest(t *testing.T) accessTest {
	t.Helper()
	t.Parallel()
	st, err := store.Open(filepath.Join(t.TempDir(), "access.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key := make([]byte, 32)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st, nil)
	s := accessTest{st: st, broker: broker.NewBroker(st, cipher, log), approverSetup: approverSetup{T: t, audit: log, pam: pam.NewService(st, log, false, key),
		auth: auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, SessionTTL: time.Hour, VaultKey: key}, log)}}
	s.broker.OnAccountChange(func(ctx context.Context, tx *sql.Tx, _ broker.ActorContext, id, what string) (int, func(), error) { // as in api.NewServer
		ended, finish, err := s.pam.CredentialChanged(ctx, tx, id, what)
		return ended, func() { finish(ctx, s.admin, "") }, err
	})
	s.admin = s.local("admin@acme.au", auth.RoleAdmin)
	s.alice, s.bob = s.local("alice@acme.au", auth.RoleOperator), s.local("bob@acme.au", auth.RoleApprover)
	return s
}

func (s accessTest) credential(name, username string) broker.CredentialMetadata {
	s.Helper()
	c, err := s.broker.Create(context.Background(), broker.ActorContext{Email: s.admin.Email}, broker.CreateInput{
		Name: name, Provider: broker.ProviderLocal, Kind: broker.KindSSHPassword, Username: username, Password: "not-a-real-one"})
	if err != nil {
		s.Fatal(err)
	}
	return c
}

func (s accessTest) approved(tgt pam.Target) pam.AccessRequest {
	s.Helper()
	req := s.ask(s.alice, tgt)
	got, err := s.pam.ApproveRequest(context.Background(), s.bob, "", req.ID, "")
	if err != nil || got.Status != pam.RequestApproved {
		s.Fatalf("approve: %s, %v", got.Status, err)
	}
	return got
}

// during runs something at the moment when the next call asks for the time, which is after it has read the target.
func (s accessTest) during(other func()) {
	var called atomic.Bool
	s.pam.SetClock(func() time.Time {
		if called.CompareAndSwap(false, true) { // the other change asks for the time too
			other()
		}
		return store.NowUTC()
	})
}

// Bob approves access as the read-only account. An administrator then makes the same stored credential sign in as root.
func TestApprovalDoesNotFollowACredentialToAnotherAccount(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	cred := s.credential("db login", "readonly")
	req := s.approved(s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID = cred.ID }))
	if _, err := s.broker.Rotate(ctx, broker.ActorContext{Email: s.admin.Email}, cred.ID, broker.RotateInput{Username: "root", Password: "another-one"}); err != nil {
		t.Fatal(err)
	}
	if _, tgt, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil {
		payload, _, err := s.broker.Resolve(ctx, broker.ActorContext{Email: s.alice.Email}, tgt.CredentialID, broker.Destination{TargetID: tgt.ID, Host: tgt.Hostname, Port: tgt.Port}, "ses", req.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("access approved for readonly now signs in as %s", payload.Username)
	}
	events, err := s.audit.Query(ctx, audit.QueryFilter{Action: "credential.rotated", Limit: 1}, false)
	if err != nil || len(events) != 1 || !strings.Contains(events[0].DetailsJSON, "root") {
		t.Errorf("the log does not say that the account changed: %+v", events[0].DetailsJSON)
	}
}

// The same with a change of the link: delete the credential by force, and attach another one.
func TestApprovalDoesNotSurviveReplacingADeletedCredential(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	low, root := s.credential("read only", "readonly"), s.credential("root", "root")
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID = low.ID })
	req := s.approved(tgt)
	if err := s.broker.DeleteWithForce(ctx, broker.ActorContext{Email: s.admin.Email}, low.ID, true); err != nil {
		t.Fatal(err)
	}
	in := inputOf(tgt)
	in.CredentialID = root.ID
	got, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, now, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil {
		t.Errorf("access approved for %q now uses %q, and %d approvals ended", low.Name, map[string]string{root.ID: root.Name}[now.CredentialID], got.ApprovalsEnded)
	}
}

// Someone asks for a target at the moment when an administrator makes it need approval.
func TestRequestSeesTheTargetAsItIsNow(t *testing.T) {
	ctx, off, on := context.Background(), false, true
	for name, ask := range map[string]func(s accessTest, id string) (pam.AccessRequest, error){
		"a normal request": func(s accessTest, id string) (pam.AccessRequest, error) {
			return s.pam.CreateRequest(ctx, s.alice, "", pam.CreateRequestInput{TargetID: id, DurationMinutes: 15, Reason: "Planned failover check"})
		},
		"emergency access": func(s accessTest, id string) (pam.AccessRequest, error) {
			return s.pam.InvokeBreakGlass(ctx, s.alice, "", pam.CreateRequestInput{TargetID: id, DurationMinutes: 15, Reason: "Database is down for everyone", TicketRef: "INC-1"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAccessTest(t)
			tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.RequireApproval, in.AllowBreakGlass = &off, &on })
			s.during(func() {
				in := inputOf(tgt)
				in.Hostname, in.Environment, in.RequireApproval, in.AllowBreakGlass = "dc-01.acme.au", pam.EnvProduction, &on, &off
				if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
					t.Error(err)
				}
			})
			req, err := ask(s, tgt.ID)
			if err != nil {
				return // refused, which is right
			}
			if _, now, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil {
				t.Errorf("nobody approved it, but it opens %s, which needs approval (%v) and has no emergency access (%v)", now.Hostname, now.RequireApproval, !now.AllowBreakGlass)
			}
		})
	}
}

// One administrator saves a new description, or imports an inventory. At the same moment another one pauses the target,
// or moves it, and someone approves access to the new host.
func TestSavingATargetDoesNotUndoAnotherChange(t *testing.T) {
	ctx := context.Background()
	for name, save := range map[string]func(s accessTest, id string, in pam.TargetInput) error{
		"edit": func(s accessTest, id string, in pam.TargetInput) error {
			_, err := s.pam.UpdateTarget(ctx, s.admin, "", id, in)
			return err
		},
		"import": func(s accessTest, _ string, in pam.TargetInput) error {
			_, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", []pam.TargetInput{in}, false)
			return err
		},
	} {
		t.Run(name+", moved", func(t *testing.T) {
			s := newAccessTest(t)
			tgt := s.target("syd-dc-01", func(*pam.TargetInput) {})
			var req pam.AccessRequest
			s.during(func() {
				moved := inputOf(tgt)
				moved.Hostname = "test-box.acme.au"
				if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, moved); err != nil {
					t.Error(err)
				}
				req = s.approved(tgt)
			})
			in := inputOf(tgt)
			in.Description = "Domain controller"
			if err := save(s, tgt.ID, in); err != nil {
				return // refused, which is right
			}
			if _, now, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil && now.Hostname != "test-box.acme.au" {
				t.Errorf("access approved for test-box.acme.au now opens %s", now.Hostname)
			}
		})
		t.Run(name+", paused", func(t *testing.T) {
			s := newAccessTest(t)
			tgt := s.target("syd-dc-01", func(*pam.TargetInput) {})
			req := s.approved(tgt)
			s.during(func() {
				if _, _, err := s.pam.SetTargetEnabled(ctx, s.admin, "", tgt.ID, false, true, "Incident"); err != nil {
					t.Error(err)
				}
			})
			in := inputOf(tgt)
			in.Description = "Domain controller"
			if err := save(s, tgt.ID, in); err != nil {
				return
			}
			if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil {
				events, _ := s.audit.Query(ctx, audit.QueryFilter{Action: "target.updated", Limit: 1}, false)
				t.Errorf("the paused target is open again, and the log only says %v changed", events[0].Details["changed"])
			}
		})
	}
}

// More time is an approval too, so it must not be given if it cannot be logged.
func TestExtensionIsNotGivenIfItCannotBeLogged(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	req := s.approved(s.target("syd-db-01", func(*pam.TargetInput) {}))
	failAudit(t, s.st)
	if got, _, err := s.pam.ExtendGrant(ctx, s.bob, "", req.ID, 45, ""); err == nil {
		t.Errorf("access is now %d minutes instead of %d, without an error or an event", got.DurationMinutes, req.DurationMinutes)
	}
}

// Two people decide on a target. One signs off, and the account is off for a moment while the other one signs off.
func TestRequestIsNotStuckAfterAnApproverComesBack(t *testing.T) {
	s, ctx, list := newAccessTest(t), context.Background(), "bob@acme.au, carl@acme.au"
	carl := s.local("carl@acme.au", auth.RoleApprover)
	req := s.ask(s.alice, s.target("syd-dc-01", func(in *pam.TargetInput) { in.ApprovalsRequired, in.Approvers = 2, &list }))
	if _, err := s.pam.ApproveRequest(ctx, s.bob, "", req.ID, ""); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		if _, err := s.auth.UpdateUser(ctx, s.admin, "", s.bob.ID, nil, &on); err != nil {
			t.Fatal(err)
		}
		if !on {
			if _, err := s.pam.ApproveRequest(ctx, carl, "", req.ID, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got, err := s.pam.FindRequests(ctx, s.bob, pam.RequestFilter{Status: string(pam.RequestPending), WithApprovals: true}); err != nil || len(got) != 1 || !got[0].CanDecide {
		t.Errorf("Bob is not offered the decision: %+v, %v", got, err)
	}
	_, bobErr := s.pam.ApproveRequest(ctx, s.bob, "", req.ID, "")
	_, carlErr := s.pam.ApproveRequest(ctx, carl, "", req.ID, "")
	if got, err := s.pam.GetRequest(ctx, req.ID); err != nil || got.Status != pam.RequestApproved {
		t.Errorf("both approvers have signed off and are active, but it is %s with %d of %d (Bob: %v, Carl: %v)", got.Status, got.ApprovalsCount, got.ApprovalsRequired, bobErr, carlErr)
	}
}

// The console clears a certificate principal that the target does not use. That is not a change of credential.
func TestUnusedPrincipalDoesNotEndAccess(t *testing.T) {
	s, ctx, off := newAccessTest(t), context.Background(), false
	cred := s.credential("db login", "ops")
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID, in.UseSSHCA, in.SSHCertPrincipal = cred.ID, &off, "ops" })
	req := s.approved(tgt)
	in := inputOf(tgt)
	in.Description, in.UseSSHCA, in.SSHCertPrincipal = "Billing database", &off, "" // what the console sends
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.pam.GetRequest(ctx, req.ID); got.Status != pam.RequestApproved {
		t.Errorf("a new description ended the access: %s", got.ReviewNote)
	}
}

// Anyone could approve. An administrator then names the one person who may.
func TestNamingApproversIsAStricterApproval(t *testing.T) {
	s, ctx, list := newAccessTest(t), context.Background(), "ciso@acme.au"
	tgt := s.target("syd-dc-01", func(*pam.TargetInput) {})
	req := s.approved(tgt)
	in := inputOf(tgt)
	in.Approvers = &list
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err == nil {
		t.Errorf("access that %s approved still opens a target that only %s may approve", req.ReviewerEmail, list)
	}
}

// An import ends access and open sessions. The preview and the result must say so.
func TestImportSaysThatItEndsAccess(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	cred := s.credential("db login", "ops")
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID, in.AllowedPrincipals = cred.ID, "alice@acme.au" })
	req := s.approved(tgt)
	partial := []pam.TargetInput{{Name: tgt.Name, Protocol: tgt.Protocol, Hostname: tgt.Hostname, EAMTier: 1, Environment: tgt.Environment, Description: "Billing database"}}
	preview, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", partial, true)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", partial, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.pam.GetRequest(ctx, req.ID); got.Status == pam.RequestApproved {
		t.Fatal("the test is wrong, the access did not end")
	}
	for name, res := range map[string]pam.TargetImportResult{"preview": preview, "result": result} {
		if len(res.Changes) != 1 || res.Changes[0].ApprovalsEnded != 1 || res.Changes[0].Settings["credential_id"] != [2]string{cred.ID, ""} || res.Changes[0].Settings["allowed_principals"][0] != "alice@acme.au" {
			t.Errorf("the %s does not say what is lost: %+v", name, res.Changes)
		}
	}
}

// An auditor checks all recordings. Meanwhile access must still end on time.
func TestCheckingRecordingsDoesNotStopExpiry(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	req := s.approved(s.target("syd-db-01", func(*pam.TargetInput) {}))
	if _, err := s.pam.CreateSession(ctx, pam.PAMSession{ID: "old", GrantID: req.ID, TargetID: req.TargetID, TargetName: "syd-db-01", Protocol: pam.ProtocolSSH,
		UserID: s.alice.ID, UserEmail: s.alice.Email, Status: pam.SessionEnded, RecordingPath: "x", RecordingSHA256: "x"}); err != nil {
		t.Fatal(err)
	}
	hashing, finish := make(chan struct{}), make(chan struct{})
	go func() {
		_ = s.pam.ForEachClosedRecordedSession(ctx, func(pam.PAMSession) error { close(hashing); <-finish; return nil })
	}()
	<-hashing
	defer close(finish)
	limited, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, _, err := s.pam.ExpireStaleGrants(limited); err != nil {
		t.Errorf("while one recording is read, the expiry job waits: %v", err)
	}
}

// These hold. Changes, failures, and callers that hang up, all at once, leave a complete log and a database that works.
func TestChangesAtOnceKeepTheLogWhole(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	tgt := s.target("busy", func(*pam.TargetInput) {})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 25 {
				c, cancel := context.WithTimeout(ctx, time.Duration(j*(i+1))*50*time.Microsecond+time.Microsecond)
				switch i % 4 {
				case 0:
					in := inputOf(tgt)
					in.Port = 22 + j%2
					_, _ = s.pam.UpdateTarget(c, s.admin, "", tgt.ID, in)
				case 1:
					if req, err := s.pam.CreateRequest(ctx, s.alice, "", pam.CreateRequestInput{TargetID: tgt.ID, Reason: "Planned failover check"}); err == nil {
						_, _ = s.pam.ApproveRequest(c, s.bob, "", req.ID, "")
					}
				case 2:
					_, _, _ = s.pam.ExpireStaleGrants(c)
				default:
					_, _ = s.audit.Record(c, audit.Entry{Action: "test.event"})
				}
				cancel()
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(40 * time.Second):
		t.Fatal("it is stuck")
	}
	if ver, err := s.audit.VerifyChain(ctx); err != nil || !ver.Valid {
		t.Errorf("the audit log: %+v, %v", ver, err)
	}
	var unlogged int
	if err := s.st.DB().QueryRow(`SELECT COUNT(*) FROM access_requests r WHERE status = 'approved' AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE e.action = 'access.approved' AND e.grant_id = r.id)`).Scan(&unlogged); err != nil || unlogged > 0 {
		t.Errorf("%d approvals are not in the log, %v", unlogged, err)
	}
	if _, err := s.pam.ApproveRequest(ctx, s.bob, "", "none", ""); !errors.Is(err, pam.ErrRequestNotFound) {
		t.Error(err)
	}
}

// The same as TestRequestSeesTheTargetAsItIsNow, but without help: an operator sends many requests while an
// administrator makes the target need approval.
func TestRequestSeesTheTargetAsItIsNowUnderLoad(t *testing.T) {
	s, ctx, off, on := newAccessTest(t), context.Background(), false, true
	leaked := 0
	const rounds = 20
	for i := range rounds {
		tgt := s.target(fmt.Sprintf("syd-db-%02d", i), func(in *pam.TargetInput) { in.RequireApproval = &off })
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				_, _ = s.pam.CreateRequest(ctx, s.alice, "", pam.CreateRequestInput{TargetID: tgt.ID, DurationMinutes: 15, Reason: "Planned failover check"})
			})
		}
		wg.Go(func() {
			in := inputOf(tgt)
			in.Environment, in.RequireApproval = pam.EnvProduction, &on
			if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		var n int
		if err := s.st.DB().QueryRow(`SELECT COUNT(*) FROM access_requests WHERE target_id = ? AND status = 'approved'`, tgt.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			leaked++
		}
	}
	if leaked > 0 {
		t.Errorf("in %d of %d rounds the operator kept access that nobody approved to a target that now needs approval", leaked, rounds)
	}
}

// Someone opens the edit form, and another administrator saves a change before they do.
func TestAnEditOfAnOlderVersionIsRefused(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	tgt := s.target("syd-db-01", func(*pam.TargetInput) {})
	first, second := inputOf(tgt), inputOf(tgt)
	first.UpdatedAt, second.UpdatedAt = tgt.UpdatedAt, tgt.UpdatedAt
	first.AllowedPrincipals, second.Description = "alice@acme.au", "Billing database"
	saved, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, second); !errors.Is(err, pam.ErrTargetChanged) {
		t.Errorf("the second edit undoes the first one: %v", err)
	}
	second.UpdatedAt, second.AllowedPrincipals = saved.UpdatedAt, saved.AllowedPrincipals
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, second); err != nil {
		t.Errorf("after looking again: %v", err)
	}
}

// A new password for the same account, or approvers that include the person who approved, change nothing about access.
func TestHarmlessChangesKeepAccess(t *testing.T) {
	s, ctx, list := newAccessTest(t), context.Background(), "ciso@acme.au, bob@acme.au"
	cred := s.credential("db login", "ops")
	tgt := s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID = cred.ID })
	req := s.approved(tgt)
	for _, username := range []string{"", "ops"} {
		if _, err := s.broker.Rotate(ctx, broker.ActorContext{Email: s.admin.Email}, cred.ID, broker.RotateInput{Username: username, Password: "a-new-one"}); err != nil {
			t.Fatal(err)
		}
	}
	in := inputOf(tgt)
	in.Approvers = &list
	if got, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, in); err != nil || got.ApprovalsEnded != 0 {
		t.Fatalf("%d approvals ended, %v", got.ApprovalsEnded, err)
	}
	if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err != nil {
		t.Errorf("the access ended: %v", err)
	}
}

// slowToEnd stands in for clients that have stopped reading, so that ending each session takes a while.
type slowToEnd struct{ took time.Duration }

func (k slowToEnd) KillSession(string, string, string, bool) bool { time.Sleep(k.took); return true }
func (k slowToEnd) KillByGrant(string, string, string, bool) int  { return 0 }
func (k slowToEnd) KillAll(string, string) int                    { return 0 }

func TestSlowClientsDoNotHoldUpTheEndOfOtherSessions(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	s.pam.SetSessionTerminator(slowToEnd{300 * time.Millisecond})
	req := s.approved(s.target("syd-db-01", func(*pam.TargetInput) {}))
	const sessions = 20
	open := func(expires string) {
		t.Helper()
		for i := range sessions {
			if _, err := s.pam.CreateSession(ctx, pam.PAMSession{ID: fmt.Sprintf("%s-%d", expires, i), GrantID: req.ID, TargetID: req.TargetID, TargetName: "syd-db-01", Protocol: pam.ProtocolSSH,
				UserID: s.alice.ID, UserEmail: s.alice.Email, Status: pam.SessionActive, ExpiresAt: expires}); err != nil {
				t.Fatal(err)
			}
		}
	}
	past, future := store.FormatTime(store.NowUTC().Add(-time.Minute)), store.FormatTime(store.NowUTC().Add(time.Hour))
	open(past)
	began := time.Now()
	if _, n, err := s.pam.ExpireStaleGrants(ctx); err != nil || n != sessions {
		t.Fatalf("%d sessions ended, %v", n, err)
	}
	if took := time.Since(began); took > sessions*300*time.Millisecond/2 {
		t.Errorf("ending expired sessions took %v", took)
	}
	open(future)
	if _, err := s.st.DB().Exec(`UPDATE users SET enabled = 0 WHERE id = ?`, s.alice.ID); err != nil {
		t.Fatal(err)
	}
	began = time.Now()
	if _, _, err := s.pam.ExpireStaleGrants(ctx); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > sessions*300*time.Millisecond/2 {
		t.Errorf("ending the sessions of an account that is off took %v", took)
	}
	var left int
	if err := s.st.DB().QueryRow(`SELECT COUNT(*) FROM pam_sessions WHERE status = 'active'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sessions are still open, %v", left, err)
	}
}

// A script replaces a secret in Key Vault every night, and gives Sliprail the address of the new version. It is the
// same secret and the same user, so access that was approved must stay, as docs/sessions.md says.
func TestNewVersionOfTheSameSecretKeepsAccess(t *testing.T) {
	const secret = "https://acme.vault.azure.net/secrets/db-ops/"
	s, ctx := newAccessTest(t), context.Background()
	cred, err := s.broker.Create(ctx, broker.ActorContext{Email: s.admin.Email}, broker.CreateInput{
		Name: "db ops", Provider: broker.ProviderAzureKeyVault, Kind: broker.KindSSHPassword, Username: "ops", ExternalRef: secret + "11111111111111111111111111111111"})
	if err != nil {
		t.Fatal(err)
	}
	req := s.approved(s.target("syd-db-01", func(in *pam.TargetInput) { in.CredentialID = cred.ID }))
	got, err := s.broker.Rotate(ctx, broker.ActorContext{Email: s.admin.Email}, cred.ID, broker.RotateInput{ExternalRef: secret + "22222222222222222222222222222222"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.pam.ValidateActiveGrant(ctx, req.ID, s.alice.ID); err != nil {
		t.Errorf("a new version of the same secret ended %d approvals: %v", got.ApprovalsEnded, err)
	}
}

// A script imports the targets from Git every night. Nothing in them is different. Someone who has the edit form open
// must still be able to save, because nobody has changed the target.
func TestImportWithoutChangesDoesNotRefuseAnEdit(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	tgt := s.target("syd-db-01", func(*pam.TargetInput) {})
	edit := inputOf(tgt)
	edit.UpdatedAt, edit.Description = tgt.UpdatedAt, "Billing database"
	res, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", []pam.TargetInput{inputOf(tgt)}, false)
	if err != nil || len(res.Changes) != 0 {
		t.Fatalf("the test is wrong, the import changed %+v, %v", res.Changes, err)
	}
	if _, err := s.pam.UpdateTarget(ctx, s.admin, "", tgt.ID, edit); errors.Is(err, pam.ErrTargetChanged) {
		t.Errorf("the import changed nothing, but the edit is refused: %v", err)
	}
}

// 500 targets, each with an open approval, get a new port in one import. Meanwhile someone asks for access elsewhere.
func TestLargeImportFinishesAndOthersCanWork(t *testing.T) {
	s, ctx := newAccessTest(t), context.Background()
	other := s.target("other", func(*pam.TargetInput) {})
	const n = 500
	inputs := make([]pam.TargetInput, n)
	for i := range inputs {
		inputs[i] = pam.TargetInput{Name: fmt.Sprintf("bulk-%03d", i), Protocol: pam.ProtocolSSH, Hostname: "10.0.2.1", Port: 22, Environment: pam.EnvStaging, EAMTier: 1, MaxDurationMinutes: 60}
	}
	if _, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", inputs, false); err != nil {
		t.Fatal(err)
	}
	rows, err := s.st.DB().Query(`SELECT id FROM targets WHERE name LIKE 'bulk-%'`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		s.approved(pam.Target{ID: id})
	}
	for i := range inputs {
		inputs[i].Port = 2222
	}
	began, asked := time.Now(), make(chan time.Duration, 1)
	go func() {
		time.Sleep(20 * time.Millisecond)
		start := time.Now()
		if _, err := s.pam.CreateRequest(ctx, s.alice, "", pam.CreateRequestInput{TargetID: other.ID, DurationMinutes: 15, Reason: "Planned failover check"}); err != nil {
			t.Error(err)
		}
		asked <- time.Since(start)
	}()
	res, err := s.pam.ImportTargetsBundle(ctx, s.admin, "", inputs, false)
	if err != nil {
		t.Fatal(err)
	}
	ended := 0
	for _, c := range res.Changes {
		ended += c.ApprovalsEnded
	}
	wait := <-asked
	t.Logf("the import took %v and ended %d approvals; a request made meanwhile took %v", time.Since(began), ended, wait)
	if ended != n {
		t.Errorf("%d of %d approvals ended", ended, n)
	}
	if wait > 10*time.Second {
		t.Errorf("a request waited %v", wait)
	}
}
