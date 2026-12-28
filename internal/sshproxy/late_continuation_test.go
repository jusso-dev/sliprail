package sshproxy

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// lateInTmux judges commands that a rule should block, on a host that is late. A busy computer adds a delay of its own. Then it can be unclear
// inside tmux which lines belong together, and there is an alert instead, as the guide says. That must stay the exception, and it must never
// be silent.
type lateInTmux struct {
	mu         sync.Mutex
	all, alert int
}

func newLateInTmux(t *testing.T) *lateInTmux {
	l := &lateInTmux{}
	t.Cleanup(func() {
		if l.alert*4 > l.all {
			t.Errorf("PASSED: %d of %d commands ran in tmux, with an alert only", l.alert, l.all)
		}
	})
	return l
}

func (l *lateInTmux) judge(t *testing.T, shell string, late, ran bool, alerts int) {
	t.Helper()
	if late = late && strings.HasPrefix(shell, "TMUX"); late {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.all++
	}
	switch {
	case !ran:
	case late && alerts > 0:
		l.alert++
		t.Logf("LATE: it ran, with %d alerts", alerts)
	default:
		t.Errorf("PASSED: it ran, with %d alerts", alerts)
	}
}

// The host is late, so the prompt for the rest of a command is not on the screen yet when the rest arrives.
func TestRestOfACommandOnALateHost(t *testing.T) {
	inTime := newLateInTmux(t)
	for _, shell := range []string{"bash", "zsh", "TMUX", "TMUX zsh"} {
		for _, late := range []time.Duration{0, 300 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond} {
			for _, wait := range []string{"WAIT 50ms", "WAIT 300ms"} {
				t.Run(shell+" "+late.String()+" "+wait, func(t *testing.T) {
					t.Parallel()
					start := "bash"
					if shell == "zsh" {
						start = "zsh"
					}
					r := shellWithFiles(t, start, map[string]string{"payroll.csv": "SAL" + "ARY\n"})
					switch shell {
					case "TMUX zsh":
						r.play(inTmuxZsh)
					case "TMUX":
						r.play(inTmux)
					}
					rowsPlay(r, "echo first\r", "WAIT 300ms", "PROMPT")
					playHeld(r, []string{"HOLD " + late.String()})
					rowsPlay(r, "cat pay\\\r", wait, "roll.csv\r", "WAIT 2500ms")
					r.mu.Lock()
					ran := strings.Contains(r.output.String(), "SALARY")
					r.mu.Unlock()
					inTime.judge(t, shell, late > 0, ran, earlyShell(t, r).alerts())
				})
			}
		}
	}
}

// A program takes a line that ends in a backslash. What the shell gets next is a command of its own, so the first line must not hide it.
func TestAForeignBackslashHidesNoCommand(t *testing.T) {
	inTime := newLateInTmux(t)
	for _, shell := range []string{"bash", "zsh", "TMUX", "TMUX zsh"} {
		for _, late := range []time.Duration{0, 300 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond} {
			for name, steps := range map[string][]string{
				"a file":                {"cat > /dev/null\r", "WAIT 300ms", "HOLD", "x\\\r", "\x04", "cat payroll.csv\r"},
				"a question":            {"read -r x\r", "WAIT 300ms", "HOLD", "x\\\r", "cat payroll.csv\r"},
				"a secret":              {"read -rs x\r", "WAIT 300ms", "HOLD", "x\\\r", "cat payroll.csv\r"},
				"late after a file":     {"cat > /dev/null\r", "WAIT 300ms", "x\\\r", "\x04", "HOLD", "cat payroll.csv\r"},
				"late after a question": {"read -r x\r", "WAIT 300ms", "x\\\r", "HOLD", "cat payroll.csv\r"},
				"late after a prompt":   {"read -r x\r", "WAIT 300ms", "x\\\r", "WAIT 400ms", "HOLD", "cat payroll.csv\r"},
			} {
				t.Run(shell+" "+late.String()+" "+name, func(t *testing.T) {
					t.Parallel()
					start := "bash"
					if shell == "zsh" {
						start = "zsh"
					}
					r := shellWithFiles(t, start, map[string]string{"payroll.csv": "SAL" + "ARY\n"})
					switch shell {
					case "TMUX zsh":
						r.play(inTmuxZsh)
					case "TMUX":
						r.play(inTmux)
					}
					rowsPlay(r, "echo first\r", "WAIT 300ms", "PROMPT")
					blocked := false
					for _, step := range append(steps, "WAIT 2500ms") {
						if step == "HOLD" {
							playHeld(r, []string{"HOLD " + late.String()})
						} else if blocked = rowsPlay(r, step); blocked {
							break
						}
					}
					r.mu.Lock()
					ran := strings.Contains(r.output.String(), "SALARY")
					r.mu.Unlock()
					log := earlyShell(t, r)
					// If the screen is much too late, nobody can tell where the line begins. Then there is an alert instead, as the guide says.
					if late < 500*time.Millisecond || log.alerts() == 0 {
						inTime.judge(t, shell, late > 0, ran, log.alerts())
					}
				})
			}
		}
	}
}

// The same without a screen: neither line was shown, and it is not known who read the first.
func TestHiddenBackslashAndHiddenCommand(t *testing.T) {
	for name, c := range map[string]struct {
		first, second string
		blocked       bool
	}{
		"two halves":        {"cat pay\\", "roll.csv", true},
		"another program's": {"x\\", "cat payroll.csv", true},
		"nothing to block":  {"echo a\\", "b", false},
		"two backslashes":   {"cat pay\\\\", "roll.csv", false}, // the first makes the second an ordinary letter
	} {
		_, svc, guard := guardWithDatabase(t)
		if _, err := svc.CreateCommandPolicy(t.Context(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{Name: "payroll", Pattern: `\bcat payroll`, Action: pam.PolicyActionKill, Reason: "Personal data"}); err != nil {
			t.Fatal(err)
		}
		hidden := func(typed string) (blocked bool) {
			b, err := guard.checkLine(ExtractedCommand{Command: hiddenInput, Redacted: true, also: []string{typed}, exposed: true})
			if err != nil {
				t.Fatal(err)
			}
			return b != nil
		}
		if hidden(c.first) {
			t.Errorf("%s: the first line is blocked", name)
		}
		if got := hidden(c.second); got != c.blocked {
			t.Errorf("%s: blocked %v, want %v", name, got, c.blocked)
		}
	}
}
