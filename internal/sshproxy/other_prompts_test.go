package sshproxy

import (
	"strings"
	"testing"
)

// With the keys of vi, "v" selects text in zsh. The line stays, and Enter runs it.
func TestSelectInZsh(t *testing.T) {
	runUndecided(t, map[string]undecidedCase{
		"v, Escape, Enter": {shell: "zsh", want: []string{"touch made", "echo end"}, full: true,
			steps: []string{"bindkey -v\r", "PROMPT", "echo hi\r", "PROMPT", "touch made", "WAIT 200ms", "\x1b", "WAIT 700ms", "v", "WAIT 300ms", "\x1b", "WAIT 700ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT"}},
	})
}

// A prompt for the rest of a command that looks like the usual one must not separate the two parts of a command.
func TestOtherSecondPrompt(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, shell, map[string]string{"payroll.csv": "SAL" + "ARY\n"})
			blocked := rowsPlay(r, "PS2='ready$ '\r", "PROMPT", "cat pay\\\r", "WAIT 400ms", "roll.csv\r", "WAIT 1500ms")
			r.mu.Lock()
			ran := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			if log := earlyShell(t, r); ran && !blocked && log.alerts() == 0 { // the line before can also have been given up, so an alert is enough
				t.Errorf("PASSED: the rule did not notice the command")
			}
		})
	}
}
