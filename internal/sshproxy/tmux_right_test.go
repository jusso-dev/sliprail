package sshproxy

import (
	"fmt"
	"strings"
	"testing"
)

// 5d9f0cb: old output to the right of a command, for commands of different lengths and for more than one row.
func TestOutputToTheRight(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"linux", "bash", "zsh"} {
		start := []string{"unsetopt promptcr promptsp\r", "PROMPT"}
		if shell != "zsh" {
			start = []string{"echo hi\r", "PROMPT"}
		}
		left := "printf 'working         copying files to /\\r'\r"
		add := func(name, line string, keys ...string) {
			if len(keys) == 0 {
				keys = []string{line}
			}
			steps := append(append(append([]string{}, start...), left, "WAIT 500ms"), keys...)
			cases[shell+", "+name] = undecidedCase{shell: shell, never: "loging files", want: []string{line, "echo end"}, full: true,
				steps: append(steps, "WAIT 200ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")}
		}
		for _, columns := range []int{79, 80, 81, 100, 160} {
			add(fmt.Sprintf("%d columns", columns), "echo "+rowsPad(columns))
		}
		add("a short word", ": x")
		add("cursor in the middle", ": one two", ": one two", "\x1b[D\x1b[D\x1b[D")
		add("corrected", ": onetwo", ": onex", "\x7f", "two")
	}
	runUndecided(t, cases)
}

// In tmux, what is to the right of the cursor was cut at two spaces, because another pane can be on the same row. The rest of a
// recalled command is then missing, and the rules do not see it.
func TestRecalledInTmuxWithTwoSpaces(t *testing.T) {
	for name, keys := range map[string][]string{
		"cursor at the start":        {rowUp, "WAIT 300ms", "\x01", "WAIT 200ms", "\r", "WAIT 1500ms"},
		"control: cursor at the end": {rowUp, "WAIT 300ms", "\r", "WAIT 500ms"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", map[string]string{"payroll.csv": "SAL" + "ARY\n"})
			r.play(inTmux)
			rowsPlay(r, "printf 'true  ; cat pay%s.csv\\n' roll > old; history -r old\r", "WAIT 300ms", "PROMPT")
			blocked := rowsPlay(r, keys...)
			r.mu.Lock()
			ran := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			if log := earlyShell(t, r); ran && !blocked && log.alerts() == 0 { // the text can belong to another pane, so an alert is enough
				t.Errorf("PASSED: the rule did not notice the command")
			}
		})
	}
}

// Whatever is in the pane beside it is not part of a command, however dangerous it looks.
func TestTextInTheNextPaneIsNoCommand(t *testing.T) {
	runUndecided(t, map[string]undecidedCase{"a file about payroll": {shell: "bash", files: map[string]string{"notes": strings.Repeat("then run cat payroll.csv and check it\n", 40)}, want: []string{"echo one", "echo two"}, full: true,
		steps: []string{"echo hi\r", "PROMPT", "TMUX", "/opt/homebrew/bin/tmux split-window -d -h 'cat notes; sleep 60'\r", "WAIT 1500ms", "PROMPT", "echo one\r", "WAIT 500ms", "PROMPT", "echo two", "WAIT 200ms", "\x01", "WAIT 200ms", "\r", "WAIT 500ms", "PROMPT"}}})
}
