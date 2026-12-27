package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// A shell without a line editor, such as sh on Ubuntu, shows its prompt after what was typed before it, and does not show that text
// again. The first time, Sliprail cannot know that, and the line could also have been the answer to a question. So the log leaves it out,
// with an alert. From then on, each line of a paste waits for the prompt, and the log has it.
func TestPasteIntoAShellWithoutAnEditor(t *testing.T) {
	for name, c := range map[string]struct {
		paste string
		want  []string
	}{
		"quiet commands":  {"true 1\rtrue 2\rtrue 3\rtrue 4\r", []string{"true 1", unclearInput, "true 3", "true 4"}},
		"with output":     {"echo a\recho b\recho c\recho d\r", []string{"echo a", unclearInput, "echo c", "echo d"}},
		"a here-document": {"cat > f <<E\rone\rtwo\rE\rwc -l f\r", []string{"cat > f <<E", unclearInput, "two", "E", "wc -l f"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := startRealShell(t, "dash", "-i")
			rowsPlay(r, c.paste, "WAIT 500ms", "PROMPT")
			log := earlyShell(t, r)
			got, wrong := []string{}, len(log.rows) != len(c.want) || log.alerts() == 0
			for i, row := range log.rows {
				got = append(got, row.Command)
				// On a busy computer, a prompt can take more than half a second, and then the log leaves out another line.
				leftOut := i > 0 && (row.Redacted || row.Command == unreadInput)
				wrong = wrong || !leftOut && row.Command != c.want[min(i, len(c.want)-1)]
			}
			if wrong {
				t.Errorf("got %q with %d alerts, want %q", got, log.alerts(), c.want)
			}
		})
	}
	for _, before := range []string{"true 1\r", "true 1\rtrue 2\r", "true 1\rtrue 2\rtrue 3\r"} {
		t.Run(fmt.Sprintf("a forbidden command after %d others", strings.Count(before, "\r")), func(t *testing.T) {
			t.Parallel()
			r := startRealShell(t, "dash", "-i")
			if !rowsPlay(r, before+"cat payroll.csv\r") {
				t.Error("it was not blocked")
			}
		})
	}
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

// The host stalls at any moment, in the middle of a line too. Each line of the paste must still have an entry.
func TestEveryLineOfAPasteWithoutAnEditorHasAnEntry(t *testing.T) {
	pastes := []string{"true 1\rtrue 2\rtrue 3\rtrue 4\r", "echo a\recho b\recho c\recho d\r", "echo a\r\recho b\recho c\recho d\r", "sleep 0.4\recho b\rsleep 0.7\recho d\r"}
	for seed := range uint64(lateSeeds) {
		paste := pastes[seed%uint64(len(pastes))]
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := startRealShell(t, "dash", "-i")
			r.mu.Lock()
			r.pieces = rand.New(rand.NewPCG(seed, 24))
			r.mu.Unlock()
			rowsPlay(r, paste, "WAIT 1s", "PROMPT")
			log := earlyShell(t, r)
			got := []string{}
			for _, row := range log.rows {
				got = append(got, row.Command)
			}
			if len(got) < 4 {
				t.Errorf("SILENT: only %q for %q, with %d alerts, on the screen %q", got, paste, log.alerts(), r.output.String())
			}
		})
	}
}
