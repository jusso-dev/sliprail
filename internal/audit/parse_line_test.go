package audit

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The hash covers DetailsRawJson, not Details. People and SIEMs read Details, so the check must not pass if the two differ, or if the line
// has something else that no hash covers.
func TestALineHasNothingThatItsHashDoesNotCover(t *testing.T) {
	l, _ := newStatusLogger(t, 0)
	ctx := context.Background()
	for _, e := range []Entry{
		{Action: "session.command", ActorEmail: "sam@acme.au", Reason: "fix <b> & \u2028 it", Details: map[string]any{"command": "cat /etc/shadow", "n": 9007199254740993, "f": 1e30, "in": map[string]any{"a": []any{1, nil}}}},
		{Action: "session.command", Reason: "not UTF-8: \xff\xfe", Details: map[string]any{"command": "echo \xff \ufffd <"}},
		{Action: "auth.login"},
	} {
		if _, err := l.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	events, err := l.Query(ctx, QueryFilter{Limit: 10}, true)
	if err != nil || len(events) != 3 {
		t.Fatalf("%d events, %v", len(events), err)
	}
	var buf bytes.Buffer
	if err := ExportJSONL(&buf, events); err != nil {
		t.Fatal(err)
	}
	genuine := buf.String()
	if res, err := VerifyJSONL(strings.NewReader(genuine), nil); err != nil || !res.Valid || res.TotalEvents != 3 {
		t.Fatalf("the original: %+v, %v\n%s", res, err, genuine)
	}
	if res, err := VerifyEventSubsetJSONL(strings.NewReader(genuine), nil); err != nil || !res.Valid {
		t.Fatalf("the original as a part: %+v, %v", res, err)
	}
	cp, err := l.GenerateCheckpoint(ctx, "Acme", "Australia")
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"other details":             {`"Details":{"command":"cat /etc/shadow"`, `"Details":{"command":"uptime"`},
		"one more detail":           {`"Details":{"command"`, `"Details":{"approved":true,"command"`},
		"a detail twice":            {`"Details":{"command"`, `"Details":{"command":"uptime","command"`},
		"no details":                {`"Details":{"command":"echo`, `"Other":{"command":"echo`},
		"details of an event":       {`"Action":"auth.login"`, `"Details":{"mfa":true},"Action":"auth.login"`},
		"a field twice":             {`"Action":"session.command"`, `"Action":"auth.login","Action":"session.command"`},
		"a field in small letters":  {`"ActorEmail":"sam@acme.au"`, `"ActorEmail":"kim@acme.au","actoremail":"sam@acme.au"`},
		"a field nobody knows":      {`"Product":`, `"Comment":"approved by phone","Product":`},
		"something after the event": {`"ProductVersion":"`, `"ApprovedBy":"kim@acme.au","ProductVersion":"`},
	} {
		forged := strings.Replace(genuine, change[0], change[1], 1)
		if forged == genuine {
			t.Fatalf("%s: nothing was changed", name)
		}
		if res, err := VerifyJSONL(strings.NewReader(forged), nil); err == nil && res.Valid {
			t.Errorf("%s: the log passes", name)
		}
		if res, err := VerifyEventSubsetJSONL(strings.NewReader(forged), nil); err == nil && res.Valid {
			t.Errorf("%s: a part of the log passes", name)
		}
		if res, err := VerifyCheckpointAgainstJSONL(cp, strings.NewReader(forged), nil); err == nil && res.Valid {
			t.Errorf("%s: the log passes with its checkpoint", name)
		}
	}
}

// A log that was cut short is a valid chain by itself. The server has seen its end, so it must not sign an archive of the rest.
func TestNoArchiveOfALogThatWasCutShort(t *testing.T) {
	l, st := newStatusLogger(t, 6)
	l.mustStatus(t)
	if _, err := st.DB().Exec(`DELETE FROM audit_events WHERE seq > 4`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.BuildSignedAuditArchive(context.Background(), "Acme", "Australia"); err == nil || !strings.Contains(err.Error(), "removed or rewritten") {
		t.Errorf("got %v", err)
	}
}
