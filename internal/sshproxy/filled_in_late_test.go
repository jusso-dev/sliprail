package sshproxy

import (
	"strings"
	"testing"
	"time"
)

// playHeld is rowsPlay with "HOLD <time>", for a host that shows nothing for a while.
func playHeld(r *realShell, steps []string) {
	for _, step := range steps {
		if text, ok := strings.CutPrefix(step, "HOLD "); ok {
			d, _ := time.ParseDuration(text)
			r.mu.Lock()
			r.held = time.Now().Add(d)
			r.mu.Unlock()
		} else {
			rowsPlay(r, step)
		}
	}
}

// "print -z" puts a command on the next line of zsh. If someone presses Enter twice, and the host pauses, the second Enter runs it before
// Sliprail has seen it. The log must have it, or an alert.
func TestTextThatTheShellFillsInLate(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, hold := range []string{"0s", "700ms", "1500ms"} {
		for name, setup := range map[string]string{"zsh": "true\r", "zsh without marks": "unset zle_bracketed_paste\r"} {
			cases[name+" "+hold] = undecidedCase{shell: "zsh", want: []string{"touch made"},
				steps: []string{setup, "PROMPT", "echo hi\r", "PROMPT", "x=ma; print -z \"touch ${x}de\"", "WAIT 300ms", "HOLD " + hold, "\r", "\r", "WAIT 2500ms", "PROMPT", "echo end\r", "PROMPT"}}
		}
	}
	runUndecided(t, cases)
}

// Someone presses Enter a few times while a command runs, to see whether the host is still there. That is not worth an entry.
func TestEnterDuringASlowCommandAddsNothing(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "linux", "dash"} {
		for name, steps := range map[string][]string{
			"typed": {"sleep 1.2\r", "WAIT 300ms", "\r", "WAIT 100ms", "\r", "WAIT 1500ms", "PROMPT"},
			"late":  {"HOLD 1500ms", "sleep 0.3\r", "\r", "\r", "WAIT 2s", "PROMPT"},
		} {
			t.Run(shell+", "+name, func(t *testing.T) {
				t.Parallel()
				r := shellWith(t, shell, nil)
				rowsPlay(r, "echo hi\r", "PROMPT")
				playHeld(r, steps)
				rowsPlay(r, "echo one\r", "PROMPT", "echo end\r", "PROMPT")
				log, got := earlyShell(t, r), []string{}
				for _, row := range log.rows {
					got = append(got, row.Command)
				}
				if want := "echo hi|sleep"; !strings.HasPrefix(strings.Join(got, "|"), want) || len(got) != 4 || got[2] != "echo one" || log.alerts() > 0 {
					t.Errorf("NEEDLESS: got %q with %d alerts", got, log.alerts())
				}
			})
		}
	}
}
