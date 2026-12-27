package sshproxy

import (
	"strings"
	"testing"
)

// A job in the background writes into a line that only the screen shows. The log must not pass that off as what ran.
func TestAnotherProgramWritesIntoTheLine(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"linux", "bash", "zsh"} {
		vi := map[string]string{"zsh": "bindkey -v\r"}[shell]
		if vi == "" {
			vi = "set -o vi\r"
		}
		job := func(text string) []string {
			return []string{"echo one\r", "PROMPT", "(sleep 3; printf '" + text + "') &\r", "WAIT 500ms"} // more than answerSpread after the last key
		}
		up := []string{"\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 4s"}
		end := []string{"; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}
		all := func(parts ...[]string) (steps []string) {
			for _, part := range parts {
				steps = append(steps, part...)
			}
			return steps
		}
		want := []string{"echo one; echo two"}
		cases[shell+", vi, after a"] = undecidedCase{shell: shell, want: want, steps: all([]string{vi, "PROMPT"}, job(`\nhalf way`), []string{"echo one", "WAIT 300ms", "\x1b", "WAIT 300ms", "a", "WAIT 4s"}, end)}
		cases[shell+", from the history"] = undecidedCase{shell: shell, want: want, steps: all(job(`\nhalf way`), up, end)}
		cases[shell+", on the same row"] = undecidedCase{shell: shell, want: want, steps: all(job(` half way`), up, end)}
		cases[shell+", another prompt over it"] = undecidedCase{shell: shell, want: want, steps: all(job(`\r\033[Kready$ echo 1`), up, end)}
		cases[shell+", a key without an answer"] = undecidedCase{shell: shell, want: want, steps: all(
			[]string{"echo one\r", "PROMPT", "(sleep 6; printf ' half way') &\r", "WAIT 500ms"}, []string{"\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 300ms", "\x1b[C", "WAIT 6s"}, end)}
		// Nothing else writes here, so there must be no alert, however long someone waits between the keys.
		cases[shell+", control: slow typing"] = undecidedCase{shell: shell, want: want, full: true, steps: all([]string{"echo one\r", "PROMPT"}, []string{"\x1b[A", "WAIT 1500ms", ";", "WAIT 1500ms", " echo", "WAIT 1500ms", " two\r", "PROMPT"})}
		cases[shell+", control: plain keys"] = undecidedCase{shell: shell, want: want, full: true, steps: all(job(`\nhalf way`), []string{"echo one", "WAIT 4s"}, end)}
	}
	runUndecided(t, cases)
}

func TestWithoutText(t *testing.T) {
	for _, c := range []struct{ line, text, instead, want string }{
		{"echo one\nhalf way; echo two", "halfway", "", "echo one; echo two"},
		{"rm half way -rf /", "halfway", "", "rm -rf /"},
		{"rm\nhalf way-rf /", "halfway", " ", "rm -rf /"},
		{"rm -rf /", "halfway", "", "rm -rf /"},
		{"half way", "halfway", "", ""},
		{"", "halfway", "", ""},
		{"ls", "", "", "ls"},
	} {
		if got := withoutText(c.line, c.text, c.instead); got != c.want {
			t.Errorf("%q without %q is %q, want %q", c.line, c.text, got, c.want)
		}
	}
}

// The rules see the line both with the other text and without it, and the log says that something is wrong.
func TestRulesSeeALineWithoutOtherText(t *testing.T) {
	m := mixedText{found: true, before: "rm", added: []string{"halfway"}}
	c := m.mark(ExtractedCommand{Command: "rm half way -rf /"})
	if c.Command != "rm half way -rf /"+mixedNote || !c.unread || !strings.Contains(strings.Join(c.also, "|"), "|rm -rf /|") || c.also[0] != "rm half way -rf /" {
		t.Errorf("got %+v", c)
	}
	if c := m.mark(ExtractedCommand{Command: hiddenInput, Redacted: true}); c.Command != hiddenInput || c.unread {
		t.Errorf("a secret was changed: %+v", c)
	}
}
