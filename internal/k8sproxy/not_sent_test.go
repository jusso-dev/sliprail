package k8sproxy_test

import (
	"context"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// One request could not be logged, and was not sent. The session goes on. The numbers in the log must have no gap, because verify-bundle
// takes a gap for an event that somebody removed.
func TestNoGapAfterARequestThatWasNotSent(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	c.do("GET", "/api/v1/namespaces/web/pods", nil)
	exec := func(sql string) {
		if _, err := c.st.DB().Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	sent := c.cluster.count()
	exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	if code, body := c.do("GET", "/api/v1/namespaces/web/pods", nil); code < 500 || c.cluster.count() != sent {
		t.Errorf("it was sent: %d %s", code, body)
	} else {
		t.Log(code, body)
	}
	exec(`DROP TRIGGER full`)
	c.do("GET", "/api/v1/namespaces/web/pods", nil)
	events, err := c.audit.Query(context.Background(), audit.QueryFilter{Action: "session.command", SessionID: c.config.SessionID, Limit: 100}, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, ev := range events {
		if n := ev.Details["seq"]; n != float64(i+1) {
			t.Errorf("event %d has the number %v", i+1, n)
		}
	}
}
