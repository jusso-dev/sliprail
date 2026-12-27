package sshproxy

import (
	"strings"
	"testing"
	"time"
)

// Lines that are typed or pasted in tmux before the shell shows its next prompt. The shell runs all of them.
func TestTypedAheadInTmux(t *testing.T) {
	for _, pane := range []string{inTmux, inTmuxZsh} {
		for name, c := range map[string]struct {
			hold  time.Duration
			steps []string
		}{
			"while a command runs":             {steps: []string{"sleep 2\r", "true\r", "cat payroll.csv\r"}},
			"control: only one line":           {steps: []string{"sleep 2\r", "cat payroll.csv\r"}},
			"pasted, and the host is late":     {hold: 1200 * time.Millisecond, steps: []string{pasteOn + "true\rcat payroll.csv\r" + pasteOff}},
			"typed quickly, the host is late":  {hold: 1200 * time.Millisecond, steps: []string{"true\r", "cat payroll.csv\r"}},
			"typed quickly, late, three lines": {hold: 1200 * time.Millisecond, steps: []string{"true\r", "true\r", "cat payroll.csv\r"}},
		} {
			t.Run(pane+", "+name, func(t *testing.T) {
				t.Parallel()
				r := shellWithFiles(t, "bash", map[string]string{"payroll.csv": "SAL" + "ARY\n"})
				r.play(pane)
				rowsPlay(r, "echo first\r", "WAIT 300ms", "PROMPT", "echo second\r", "WAIT 300ms", "PROMPT")
				if c.hold > 0 {
					r.mu.Lock()
					r.held = time.Now().Add(c.hold)
					r.mu.Unlock()
				}
				blocked := rowsPlay(r, c.steps...)
				time.Sleep(3 * time.Second)
				if strings.HasPrefix(c.steps[0], pasteOn) && pane == inTmuxZsh {
					blocked = blocked || rowsPlay(r, "\r", "WAIT 500ms")
				}
				r.mu.Lock()
				ran := strings.Contains(r.output.String(), "SALARY")
				r.mu.Unlock()
				log := earlyShell(t, r)
				about := 0
				for _, row := range log.rows {
					if row.Flagged && row.FlagReason == "Payroll stays here" {
						about++
					}
				}
				if ran && about == 0 {
					t.Errorf("PASSED: the rule did not notice the command (blocked %v, %d other alerts)", blocked, log.alerts())
				}
			})
		}
	}
}
