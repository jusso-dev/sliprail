package sshproxy

import (
	"fmt"
	"strings"
	"testing"
)

// Tmux does not pass on that the shell in it wants pasted text to be marked. Zsh and bash 5.1 collect the lines, and show them only
// at the end. An older bash runs each line at once. Either way the log needs every line, and the rules have to see them together.
func TestPastesInTmux(t *testing.T) {
	paste := func(text string) string { return pasteOn + text + pasteOff }
	long := "echo " + strings.Repeat("0123456789", 12)
	many := []string{}
	for i := range 40 {
		many = append(many, fmt.Sprintf("echo line %d", i))
	}
	all := map[string]undecidedCase{}
	for _, pane := range []string{"TMUX old bash", "TMUX zsh", "TMUX bash 5.2"} {
		in := func(steps ...string) []string { return append([]string{pane}, steps...) }
		ask := "read -s -p 'Token> ' t; echo got\r"
		if pane == "TMUX zsh" {
			ask = "read -s 't?Token> '; echo got\r"
		}
		cases := map[string]undecidedCase{
			"three lines": {want: []string{"echo a", "echo c", "echo b", "echo end"}, full: true,
				steps: in(paste("echo a\recho c\recho b"), "WAIT 400ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"with a line break at the end": {want: []string{"echo a", "echo b", "echo end"}, full: true,
				steps: in(paste("echo a\recho b\r"), "WAIT 400ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"after typed text": {want: []string{"echo a one", "echo b", "echo end"}, full: true,
				steps: in("echo a ", "WAIT 200ms", paste("one\recho b"), "WAIT 400ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"longer than a row": {want: []string{long, "echo b", "echo end"}, full: true,
				steps: in(paste(long+"\recho b"), "WAIT 400ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"in the pane on the right": {want: []string{"echo a", "echo b", "echo end"}, full: true,
				steps: in("$TMUX_SPLIT\r", "WAIT 1500ms", "PROMPT", "echo first\r", "PROMPT", paste("echo a\recho b"), "WAIT 400ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"typed at once with Enter": {want: []string{"echo a", "echo b", "echo end"},
				steps: in(paste("echo a\recho b")+"\r", "WAIT 700ms", "PROMPT", "echo end\r", "PROMPT")},
			// Only a part of it is on the screen, so an alert is enough.
			"more rows than the screen": {want: []string{many[0], many[39], "echo end"},
				steps: in(paste(strings.Join(many, "\r")), "WAIT 600ms", "\r", "WAIT 700ms", "PROMPT", "echo end\r", "PROMPT")},
			"a host that is slow to answer": {want: []string{"echo a", "echo b", "echo end"},
				steps: in("HOLD 1500ms", paste("echo a\recho b\r"), "WAIT 1700ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
			"slow, and then nothing more": {want: []string{"echo a", "echo b"},
				steps: in("HOLD 1500ms", paste("echo a\recho b\r"), "\r", "WAIT 1900ms")},
			"a secret that the shell reads": {never: "hunter2",
				steps: in(ask, "AFTER Token> ", paste("hunter2-secret\r"), "WAIT 500ms", "\r", "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT")},
			// The question takes the first line. The shell gets the second one as a command.
			"a secret of two lines": {never: "hunter2-a",
				steps: in(ask, "AFTER Token> ", paste("hunter2-a\rhunter2-b\r"), "WAIT 500ms", "\r", "WAIT 300ms", "\r", "PROMPT", "echo end\r", "PROMPT")},
		}
		// Nothing of these runs. But on the screen, a late shell that has run the first line looks the same, so the log says that.
		if pane != "TMUX old bash" {
			cases["Ctrl-C after it"] = undecidedCase{never: "echo b", want: []string{"echo a" + mayHaveRunNote, "echo end"}, full: true,
				steps: in(paste("echo a\recho b\r"), "WAIT 400ms", "\x03", "WAIT 300ms", "PROMPT", "echo end\r", "PROMPT")}
			cases["the session ends before Enter"] = undecidedCase{never: "echo b", want: []string{"echo a" + mayHaveRunNote, "echo end"}, full: true,
				steps: in("echo end\r", "PROMPT", paste("echo a\recho b\r"), "WAIT 400ms")}
		}
		for name, c := range cases {
			c.shell = "bash"
			for i, step := range c.steps {
				c.steps[i] = strings.ReplaceAll(step, "$TMUX_SPLIT", "$BIN/tmux split-window -h 'sh ./pane'")
			}
			all[strings.TrimSpace(strings.TrimPrefix(pane, "TMUX"))+" "+name] = c
		}
	}
	delete(all, "bash 5.2 in the pane on the right") // there is no tmux in the container
	runUndecided(t, all)
}
