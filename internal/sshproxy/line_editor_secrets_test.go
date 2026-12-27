package sshproxy

import (
	"strings"
	"testing"
	"time"
)

// A question on the same row as the answer, from a program with a line editor. The marks and any text to the left count as a shell.
func TestSecretsAtQuestionsOnTheSameRow(t *testing.T) {
	cases := map[string]undecidedCase{}
	for name, ask := range map[string]string{
		"a question mark": "What is your API token? ",
		"a sentence":      "Paste your API token and press Enter ",
	} {
		for kind, read := range map[string]string{"marks": "read -e -p '" + ask + "' x", "control without marks": "read -p '" + ask + "' x"} {
			script := map[string]string{"ask": "sleep 1; " + read + "; echo got ${#x}"}
			run := func(answer ...string) []string {
				return append(append([]string{"echo hi\r", "PROMPT", "bash ask\r"}, answer...), "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT")
			}
			cases["linux, "+name+", "+kind+", typed at it"] = undecidedCase{shell: "linux", files: script, never: "hunter2", steps: run("SEE "+strings.TrimSpace(ask), "WAIT 400ms", "hunter2\r")}
			cases["linux, "+name+", "+kind+", typed early"] = undecidedCase{shell: "linux", files: script, never: "hunter2", steps: run("WAIT 200ms", "hunter2", "SEE "+strings.TrimSpace(ask), "WAIT 400ms", "\r")}
		}
		cases["zsh, "+name+", vared"] = undecidedCase{shell: "zsh", files: map[string]string{"ask": "x=; vared -p '" + ask + "' x; echo got ${#x}"}, never: "hunter2",
			steps: []string{"echo hi\r", "PROMPT", "zsh -f ask\r", "SEE " + strings.TrimSpace(ask), "WAIT 400ms", "hunter2\r", "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}}
	}
	runUndecided(t, cases)
}

// Where the shell's own prompt has no name, an empty prompt with marks still counts as a shell.
func TestSecretsWhereThePromptHasNoName(t *testing.T) {
	cases := map[string]undecidedCase{}
	for name, prompt := range map[string]string{"dollar": "$ ", "starship": "❯ "} {
		script := map[string]string{"ask": "sleep 1; echo 'Paste your API token and press Enter.'; read -e x; echo got ${#x}"}
		run := func(answer ...string) []string {
			return append(append([]string{"PS1='" + prompt + "'\r", "WAIT 500ms", "echo hi\r", "WAIT 500ms", "bash ask\r"}, answer...), "SEE got 7", "WAIT 1700ms", "echo end\r", "WAIT 500ms")
		}
		cases[name+", typed at it"] = undecidedCase{shell: "linux", files: script, never: "hunter2", steps: run("SEE press Enter.", "WAIT 400ms", "hunter2\r")}
		cases[name+", typed early"] = undecidedCase{shell: "linux", files: script, never: "hunter2", steps: run("WAIT 200ms", "hunter2\r")}
	}
	runUndecided(t, cases)
}

// Once "> " has been used for the rest of a command, it is a known prompt for the whole session.
func TestSecretsAfterALoop(t *testing.T) {
	const above = "sleep 1; echo 'Paste your API token and press Enter.'; "
	loop := []string{"echo hi\r", "PROMPT", "for i in 1 2; do\r", "WAIT 300ms", "echo item $i\r", "WAIT 300ms", "done\r", "PROMPT"}
	tail := []string{"SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}
	all := func(parts ...[]string) (steps []string) {
		for _, part := range parts {
			steps = append(steps, part...)
		}
		return steps
	}
	early := []string{"bash ask\r", "WAIT 200ms", "hunter2\r"}
	arrow := map[string]string{"ask": above + "read -e -p '> ' x; echo got ${#x}"}
	cases := map[string]undecidedCase{
		"linux, control: no loop before": {shell: "linux", files: arrow, never: "hunter2", steps: all([]string{"echo hi\r", "PROMPT"}, early, tail)},
		"linux, a loop before":           {shell: "linux", files: arrow, never: "hunter2", steps: all(loop, early, tail)},
		"linux, inside a loop, nothing to the left": {shell: "linux", files: map[string]string{"ask": above + "read -e x; echo got ${#x}"}, never: "hunter2",
			steps: all([]string{"echo hi\r", "PROMPT", "for i in 1; do\r", "WAIT 300ms", "bash ask\r", "WAIT 300ms", "done\r", "WAIT 200ms", "hunter2\r"}, tail)},
	}
	for name, sign := range map[string]string{"another arrow": "❯ ", "a double arrow": "=> "} {
		cases["linux, "+name] = undecidedCase{shell: "linux", files: map[string]string{"ask": above + "read -e -p '" + sign + "' x; echo got ${#x}"}, never: "hunter2",
			steps: all([]string{"echo hi\r", "PROMPT"}, early, tail)}
	}
	runUndecided(t, cases)
}

const slowCompletion = "_slow() { sleep 2.5; COMPREPLY=(longname); }; complete -F _slow show; show() { echo shown $1; }\r"

// Ordinary work in which nothing else writes to the line. There must be no alert, and the log must have the command.
func TestNeedlessNotes(t *testing.T) {
	zshSlow := []string{"autoload -Uz compinit; compinit -u -D\r", "WAIT 1500ms", "show() { echo shown $1 }; _slow() { sleep 2.5; compadd longname }; compdef _slow show\r", "WAIT 500ms"}
	runUndecided(t, map[string]undecidedCase{
		// The echo of the last letters arrives after Tab was sent, as on any connection slower than someone types.
		"bash, slow completion, letters and Tab together": {shell: "bash", want: []string{"show longname"}, full: true,
			steps: []string{slowCompletion, "PROMPT", "show lon\t", "WAIT 4s", "\r", "PROMPT", "echo end\r", "PROMPT"}},
		"bash, slow completion, a delay of 250 ms": {shell: "bash", want: []string{"show longname"}, full: true,
			steps: []string{slowCompletion, "PROMPT", "show lo", "WAIT 300ms", "HOLD 250ms", "n", "\t", "WAIT 4s", "\r", "PROMPT", "echo end\r", "PROMPT"}},
		"bash, control: slow completion, Tab later": {shell: "bash", want: []string{"show longname"}, full: true,
			steps: []string{slowCompletion, "PROMPT", "show lon", "WAIT 400ms", "\t", "WAIT 4s", "\r", "PROMPT", "echo end\r", "PROMPT"}},
		"zsh, slow completion, letters and Tab together": {shell: "zsh", want: []string{"show longname"}, full: true,
			steps: append(append([]string{}, zshSlow...), "PROMPT", "show lon\t", "WAIT 4s", "\r", "PROMPT", "echo end\r", "PROMPT")},
		"bash, Up, the host answers after 4 s": {shell: "bash", want: []string{"echo one"}, full: true,
			steps: []string{"echo one\r", "PROMPT", "HOLD 4s", "\x1b[A", "WAIT 4500ms", "\r", "PROMPT", "echo end\r", "PROMPT"}},
		"zsh, a job ends while a line is recalled": {shell: "zsh", want: []string{"echo one; echo two"}, full: true,
			steps: []string{"sleep 3 &\r", "PROMPT", "echo one\r", "PROMPT", "\x1b[A", "WAIT 4s", "; echo two\r", "PROMPT", "echo end\r", "PROMPT"}},
	})
}

// Something else writes into the line, long after the last key. There must be a note or an alert.
func TestSilentMixes(t *testing.T) {
	up := "\x1b[A"
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"bash", "zsh"} {
		// A job that prints dots, and a dot in what was typed.
		cases[shell+", a dot"] = undecidedCase{shell: shell, want: []string{"=echo one; ls ./"},
			steps: []string{"echo one\r", "PROMPT", "(sleep 4; printf .) &\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 200ms", "; ls ./", "WAIT 5s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
		// The text comes to the right of the cursor, and the cursor goes back.
		cases[shell+", to the right of the cursor"] = undecidedCase{shell: shell, want: []string{"=echo one"},
			steps: []string{"echo one\r", "PROMPT", `(sleep 4; printf '\0337\033[5Ctwo\0338') &` + "\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 200ms", "\x01", "WAIT 5s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
		cases[shell+", three dots and Tab"] = undecidedCase{shell: shell, want: []string{"=echo one #..."},
			steps: []string{"setopt interactivecomments 2>/dev/null\r", "WAIT 300ms", "echo one #...\r", "PROMPT", `(sleep 4; printf '\r\033[Kready$ echo two') &` + "\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 200ms", "\t", "WAIT 5s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
	}
	quiet := map[string]string{"bash": "bind 'set bell-style none'\r", "zsh": "unsetopt beep\r"}
	for shell, off := range quiet {
		cases[shell+", Tab finds nothing, no bell"] = undecidedCase{shell: shell, want: []string{"=echo one"},
			steps: []string{off, "PROMPT", "echo one\r", "PROMPT", "(sleep 6; printf ' half way') &\r", "WAIT 500ms", up, "WAIT 200ms", up, "WAIT 200ms", "\t", "WAIT 7s", "\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}}
	}
	runUndecided(t, cases)
}

// A rule that blocks can be passed with a letter that was typed and taken back.
func TestRuleIsPassedWithATypedLetter(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, shell, map[string]string{"payroll.csv": "SALARY\n"})
			for _, step := range []string{"cat pay\r", "WAIT 500ms", "(sleep 4; printf x) &\r", "WAIT 500ms", "\x1b[A", "WAIT 200ms", "\x1b[A", "WAIT 200ms", "x", "WAIT 200ms", "\x7f", "WAIT 5s", "roll.csv\r", "WAIT 1s"} {
				if text, ok := strings.CutPrefix(step, "WAIT "); ok {
					d, _ := time.ParseDuration(text)
					time.Sleep(d)
				} else if r.typeKeys(step) != nil {
					return // blocked, as it should be
				}
			}
			r.mu.Lock()
			ran := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			if log := earlyShell(t, r); ran && log.alerts() == 0 {
				t.Errorf("SILENT: the rule did not see the command, and there is no alert")
			}
		})
	}
}
