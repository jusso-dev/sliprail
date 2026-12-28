package k8sproxy_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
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

// Someone types while a command runs, and then only watches. The database is full when that is logged. The shell must end at the first line
// that cannot be logged, also if no key follows.
func TestExecEndsIfALineTypedAheadCannotBeLogged(t *testing.T) {
	for _, lines := range []int{1, 8} {
		t.Run(fmt.Sprint(lines), func(t *testing.T) {
			c := newEnv(t, nil, nil).connect()
			shell, code, body := c.exec("command=busy&stdin=true&tty=true")
			if shell == nil {
				t.Fatal(code, body)
			}
			shell.readUntil("web$ ")
			before := busyRan.Load()
			for i := range lines + 1 {
				shell.typeText(fmt.Sprintf("touch m%d\r", i))
				time.Sleep(50 * time.Millisecond)
			}
			if _, err := c.st.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			out, _ := shell.readUntil("")
			took := time.Since(started)
			ses := c.execSession(pam.SessionKilled)
			if ran := busyRan.Load() - before; ran > 4 || took > 4500*time.Millisecond { // readUntil gives up after 5 seconds
				t.Errorf("%d of %d ran, and it ended after %v\n%q", ran, lines+1, took, out)
			}
			if !strings.Contains(ses.TerminationReason, "could not be checked and logged") {
				t.Errorf("%s: %s", ses.TerminatedBy, ses.TerminationReason)
			}
		})
	}
}

// Many requests at once, while the database refuses some of them. The numbers must have no gap and no double, and nothing may hang.
func TestManyRequestsWhileSomeCannotBeLogged(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	exec := func(sql string) {
		if _, err := c.st.DB().Exec(sql); err != nil {
			t.Error(err)
		}
	}
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() { c.do("GET", "/api/v1/namespaces/web/pods", nil) })
	}
	wg.Go(func() {
		for range 5 {
			exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
			time.Sleep(5 * time.Millisecond)
			exec(`DROP TRIGGER full`)
			time.Sleep(5 * time.Millisecond)
		}
	})
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("HANGS")
	}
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
	t.Logf("%d logged, %d sent", len(events), c.cluster.count())
	if len(events) != c.cluster.count() {
		t.Errorf("%d logged, %d sent", len(events), c.cluster.count())
	}
}
