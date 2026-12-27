package audit

import (
	"context"
	"testing"
	"time"
)

// The end of a session cannot be undone, so it must be in the log once there is space on the disk again.
func TestEventsWaitForSpaceOnTheDisk(t *testing.T) {
	l, st := newStatusLogger(t, 2)
	l.waiting.every = 20 * time.Millisecond
	ctx := context.Background()
	if _, err := st.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	details := map[string]any{"status": "ended"}
	l.RecordAfterwards(Entry{Action: "session.ended", SessionID: "s1", Details: details})
	l.RecordAfterwards(Entry{Action: "session.recording_sealed", SessionID: "s1"})
	if len(details) != 1 {
		t.Errorf("the details of the caller were changed: %v", details)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := l.Record(ctx, Entry{Action: "credential.brokered"}); err == nil {
		t.Error("Record must say that nothing was logged")
	}
	if _, err := st.DB().Exec(`DROP TRIGGER full`); err != nil {
		t.Fatal(err)
	}
	var events []Event
	for range 200 {
		time.Sleep(20 * time.Millisecond)
		var err error
		if events, err = l.Query(ctx, QueryFilter{Limit: 10}, true); err != nil {
			t.Fatal(err)
		}
		if len(events) == 4 {
			break
		}
	}
	if len(events) != 4 || events[2].Action != "session.ended" || events[3].Action != "session.recording_sealed" {
		t.Fatalf("got %+v", events)
	}
	if events[2].Details["status"] != "ended" || events[2].Details[happenedAtKey] == nil {
		t.Errorf("the event does not say when it happened: %v", events[2].Details)
	}
	l.RecordAfterwards(Entry{Action: "session.ended", SessionID: "s2"})
	res, err := l.VerifyChain(ctx)
	if err != nil || !res.Valid || res.TotalEvents != 5 {
		t.Errorf("%+v, %v", res, err)
	}
	if events, _ = l.Query(ctx, QueryFilter{Limit: 10}, true); events[4].Details[happenedAtKey] != nil {
		t.Errorf("an event that did not wait: %v", events[4].Details)
	}
}
