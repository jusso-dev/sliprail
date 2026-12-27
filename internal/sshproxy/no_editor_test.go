package sshproxy

import (
	"strings"
	"testing"
)

// A shell without a line editor, such as sh on Ubuntu, shows its prompt after what was typed before it, and does not show that text
// again. Someone who pastes several commands must find all of them in the log, and the rules must stop them.
func TestPasteIntoAShellWithoutAnEditor(t *testing.T) {
	for name, c := range map[string]struct {
		paste string
		want  []string
	}{
		"quiet commands":  {"true 1\rtrue 2\rtrue 3\rtrue 4\r", []string{"true 1", "true 2", "true 3", "true 4"}},
		"with output":     {"echo a\recho b\recho c\r", []string{"echo a", "echo b", "echo c"}},
		"a here-document": {"cat > f <<E\rone\rtwo\rE\rwc -l f\r", []string{"cat > f <<E", "one", "two", "E", "wc -l f"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := startRealShell(t, "dash", "-i")
			rowsPlay(r, c.paste, "WAIT 500ms", "PROMPT")
			log := earlyShell(t, r)
			got := []string{}
			for _, row := range log.rows {
				got = append(got, row.Command)
			}
			if strings.Join(got, "|") != strings.Join(c.want, "|") || log.alerts() > 0 {
				t.Errorf("got %q with %d alerts, want %q", got, log.alerts(), c.want)
			}
		})
	}
	t.Run("a forbidden command", func(t *testing.T) {
		t.Parallel()
		r := startRealShell(t, "dash", "-i")
		if !rowsPlay(r, "true 1\rtrue 2\rcat payroll.csv\r") {
			t.Error("it was not blocked")
		}
	})
}

// While a slow command runs, nobody can tell what the next lines are for, because it could read them. But each of them has an entry.
func TestLinesTypedDuringASlowCommandAllHaveAnEntry(t *testing.T) {
	t.Parallel()
	r := startRealShell(t, "dash", "-i")
	rowsPlay(r, "sleep 1.2\rtrue 2\rtrue 3\rtrue 4\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")
	if log := earlyShell(t, r); len(log.rows) < 5 {
		t.Errorf("5 lines ran, but the log has only %+v", log.rows)
	}
}

// The text in front of the prompt can only be a line that waits there if it is all that the row has.
func TestIsBeforePrompt(t *testing.T) {
	for screen, want := range map[string]bool{
		"host$ true\r\ntrue 2host$ ":                 true,
		"host$ true\r\nContinue? [y/n] true 2host$ ": false, // a program got it
		"host$ true\r\ntrue 2\r\nhost$ ":             false,
		"host$ true\r\ntrue 2host$ true 2":           false, // the shell has shown it again
		"host$ true\r\nroot$ ":                       false,
	} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("host$ "))
		p.FeedInput([]byte("true"))
		p.ObserveOutput([]byte("true"))
		p.FeedInput([]byte("\r"))
		p.FeedInput([]byte("true 2"))
		_, after, _ := strings.Cut(screen, "host$ true")
		p.ObserveOutput([]byte(after))
		if got := p.isBeforePrompt(); got != want {
			t.Errorf("%q: %v, want %v", screen, got, want)
		}
	}
}
