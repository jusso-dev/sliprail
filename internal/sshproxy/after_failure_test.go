package sshproxy

import (
	"strings"
	"testing"
	"time"
)

// What the host has run already is not held back, so a count without it would make the evidence look complete.
func TestCountHasWhatRan(t *testing.T) {
	for name, c := range map[string]ExtractedCommand{
		"typed early":             {Command: "touch a", early: 1},
		"shown after Enter":       {Command: "touch a" + confirmedNote, also: []string{"touch a"}, ran: true},
		"shown later, left out":   {Command: "touch a" + confirmedNote, ran: true, checked: true},
		"held back (must not be)": {Command: "touch a"},
	} {
		db, _, guard := guardWithDatabase(t)
		if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
			t.Fatal(err)
		}
		_, err := guard.checkAll([]ExtractedCommand{c})
		guard.Finish()
		want := 1
		if strings.HasPrefix(name, "held") {
			want = 0
		}
		if got := guard.Count(); got != want {
			t.Errorf("%s: count %d, want %d (%v)", name, got, want, err)
		}
	}
}

// Many lines arrive at once, and one from before cannot be logged. The rest must not be sent.
func TestNothingIsSentAfterAFailure(t *testing.T) {
	db, _, guard := guardWithDatabase(t)
	ended := make(chan struct{})
	guard.OnFailure(func() { close(ended) })
	guard.ObserveOutput([]byte("ready$ "))
	time.Sleep(50 * time.Millisecond)
	var sent []string
	send := func(b []byte) error { sent = append(sent, string(b)); return nil }
	// A line that was typed early waits in the queue, and its write fails while Input waits for the echo of the next one.
	guard.mu.Lock()
	guard.queue = append(guard.queue, logEntry{seq: 1, command: "touch early", early: 99, entered: time.Now().Add(-time.Minute)})
	guard.seq = 1
	guard.mu.Unlock()
	if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands WHEN NEW.seq = 1 BEGIN SELECT RAISE(ABORT, 'database is locked'); END`); err != nil {
		t.Fatal(err)
	}
	guard.mu.Lock()
	q := guard.queue
	guard.queue = nil
	guard.mu.Unlock()
	started := false
	_, err := guard.Input([]byte("touch b\rtouch c\r"), func(b []byte) error {
		if !started {
			started = true
			guard.queue = q // as if it had come clear only now; Input holds the lock
		}
		return send(b)
	})
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Error("the session was not ended")
	}
	if all := strings.Join(sent, ""); strings.Contains(all, "\r") {
		t.Errorf("SENT after the failure: %q, err %v", all, err)
	}
}
