package api_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// An auditor opens a session and sees why the person had access and who allowed it. They find it by that reason or its ticket.
// The export has only what the list shows.
func TestSessionsSayWhyThereWasAccess(t *testing.T) {
	ctx := context.Background()
	srv, _ := setupTestServer(t)
	people := map[string]*auth.User{}
	for _, email := range []string{"alice.operator@acme.demo", "bob.approver@acme.demo", "carol.admin@acme.demo"} {
		u, _, _, err := srv.Auth.AuthenticateDemoPersona(ctx, email, "", "")
		if err != nil {
			t.Fatal(err)
		}
		people[strings.SplitN(email, ".", 2)[0]] = u
	}
	yes, no := true, false
	target, err := srv.PAM.CreateTarget(ctx, people["carol"], "", pam.TargetInput{Name: "syd-pay-01", Protocol: pam.ProtocolSSH, Environment: pam.EnvProduction, Hostname: "10.0.0.1", Port: 22,
		MaxDurationMinutes: 60, RequireApproval: &yes, ApprovalsRequired: 1, RequireTicket: &no, AllowBreakGlass: &yes})
	if err != nil {
		t.Fatal(err)
	}
	connect := func(id string, grant pam.AccessRequest) {
		t.Helper()
		if _, err := srv.PAM.CreateSession(ctx, pam.PAMSession{ID: id, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH, UserID: people["alice"].ID, UserEmail: people["alice"].Email}); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(reason, ticket string) pam.AccessRequest {
		t.Helper()
		r, err := srv.PAM.CreateRequest(ctx, people["alice"], "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: reason, TicketRef: ticket})
		if err != nil {
			t.Fatal(err)
		}
		if r, err = srv.PAM.ApproveRequest(ctx, people["bob"], "", r.ID, "Go ahead"); err != nil {
			t.Fatal(err)
		}
		return r
	}
	connect("ses-pay", ask("Restart the payroll app", "CHG-1042"))
	connect("ses-disk", ask("Check the disk", "CHG-7"))
	emergency, err := srv.PAM.InvokeBreakGlass(ctx, people["alice"], "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 15, Reason: "Production is down", TicketRef: "INC-1"})
	if err != nil {
		t.Fatal(err)
	}
	connect("ses-emergency", emergency)
	auditor := loginDemo(t, srv, "dave.auditor@acme.demo")

	get := func(id string) (out struct {
		Session struct {
			Reason    string
			TicketRef string `json:"ticket_ref"`
		}
		Access struct {
			Emergency bool
			Approvals []struct{ By, Note string }
			Review    *struct{ By string }
		}
	}) {
		t.Helper()
		if err := json.Unmarshal(doJSON(t, srv, http.MethodGet, "/api/v1/sessions/"+id, auditor, nil).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if s := get("ses-pay"); s.Session.Reason != "Restart the payroll app" || s.Session.TicketRef != "CHG-1042" || s.Access.Emergency || len(s.Access.Approvals) != 1 || s.Access.Approvals[0].By != "bob.approver@acme.demo" || s.Access.Approvals[0].Note != "Go ahead" {
		t.Errorf("%+v", s)
	}
	if s := get("ses-emergency"); !s.Access.Emergency || len(s.Access.Approvals) != 0 || s.Access.Review != nil {
		t.Errorf("%+v", s)
	}
	if _, err := srv.PAM.ReviewBreakGlass(ctx, people["bob"], "", emergency.ID, "Looked at it"); err != nil {
		t.Fatal(err)
	}
	if s := get("ses-emergency"); s.Access.Review == nil || s.Access.Review.By != "bob.approver@acme.demo" {
		t.Errorf("%+v", s)
	}

	for search, want := range map[string]string{"payroll": "ses-pay", "chg-1042": "ses-pay", "disk": "ses-disk", "nothing like it": ""} {
		var list struct{ Sessions []struct{ ID string } }
		path := "?q=" + strings.ReplaceAll(search, " ", "+")
		if err := json.Unmarshal(doJSON(t, srv, http.MethodGet, "/api/v1/sessions"+path, auditor, nil).Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		found := ""
		for _, s := range list.Sessions {
			found += s.ID
		}
		if found != want {
			t.Errorf("%q finds %q, want %q", search, found, want)
		}
		rows, err := csv.NewReader(doJSON(t, srv, http.MethodGet, "/api/v1/sessions/export"+path, auditor, nil).Body).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if exported := len(rows) - 1; exported != len(list.Sessions) || exported == 1 && rows[1][0] != want {
			t.Errorf("%q exports %q", search, rows[1:])
		}
	}
}
