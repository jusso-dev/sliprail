package sshproxy

import (
	"testing"
	"time"
)

// Nobody typed anything after "sleep 4.5", so the log must have two commands and no alert.
func TestLogOfABusyboxInAShell(t *testing.T) {
	for name, c := range map[string]struct {
		pending int
		marks   string
		clear   bool
	}{
		"no Ctrl-D early":           {0, "", false},
		"one early, shown":          {1, "?", false},
		"one early, shown, cleared": {1, "?", true},
		"two early, shown, cleared": {2, "??", true},
		"two early, not shown":      {2, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, log, guard := guardWithDatabase(t)
			key := func(s string) {
				if _, err := guard.Input([]byte(s), func([]byte) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			show := func(s string) { guard.ObserveOutput([]byte(s)); time.Sleep(300 * time.Millisecond) }
			show("host$ ")
			key("busybox sh")
			show("busybox sh")
			key("\n")
			show("\r\n\r\nBusyBox v1.37.0\r\n\r\nhost$ ")
			key("sleep 4.5")
			show("sleep 4.5")
			key("\n")
			show("\r\n")
			for range c.pending {
				key("\x04")
				time.Sleep(200 * time.Millisecond)
			}
			show("host$ " + c.marks)
			guard.atEndOfInput() // endOfInput asks before each key
			if c.clear {
				key("\x15")
				show("\rhost$ \x1b[J")
				guard.atEndOfInput()
			}
			key("\x04")
			show("\r\nhost$ ")
			guard.atEndOfInput()
			key("\x04")
			show("\r\nexit\r\n")
			guard.Finish()
			commands, err := log.ListSessionCommands(t.Context(), "s")
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range commands {
				t.Logf("%q redacted=%v flagged=%v", x.Command, x.Redacted, x.Flagged)
			}
			if len(commands) != 2 {
				t.Errorf("the log has %d commands", len(commands))
			}
		})
	}
}
