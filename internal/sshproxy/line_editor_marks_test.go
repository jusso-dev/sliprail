package sshproxy

import "testing"

// Bash since version 5.1, zsh, and every other program with a line editor say when they begin to read a line. A script that asks for
// a secret with "read -e" does that too, so it proves nothing about who reads. These cases need such a bash: the one of a Mac is too
// old, so they also run in a container, and on Linux.
func TestSecretsAfterTheMarksOfALineEditor(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"bash", "linux"} {
		for name, c := range map[string]struct{ ask, see string }{
			"a sentence above, and an arrow": {"echo 'Paste your API token and press Enter.'; read -e -p '> ' x", "press Enter."},
			"a hint in between":              {"echo 'Paste the API token:'; echo '(from https://portal.example.com/tokens)'; read -e -p '> ' x", "portal"},
			"nothing to the left":            {"echo 'Paste your API token and press Enter.'; read -e x", "press Enter."},
			"a name and an arrow":            {"read -e -p 'vault> ' x", "vault>"},
		} {
			script := map[string]string{"ask": "sleep 1.5; " + c.ask + "; echo got ${#x}"}
			steps := func(answer ...string) []string {
				return append(append([]string{"echo hi\r", "PROMPT", "bash ask\r"}, answer...), "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT")
			}
			cases[shell+", "+name+", typed early, then Enter"] = undecidedCase{shell: shell, files: script, never: "hunter2", steps: steps("WAIT 300ms", "hunter2", "SEE "+c.see, "WAIT 500ms", "\r")}
			cases[shell+", "+name+", typed early with Enter"] = undecidedCase{shell: shell, files: script, never: "hunter2", steps: steps("WAIT 300ms", "hunter2\r")}
		}
	}
	runUndecided(t, cases)
}

// Shells whose prompt says little still have their commands in the log.
func TestCommandsAtSparsePrompts(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"bash", "linux"} {
		for name, prompt := range map[string]string{"dollar": "$ ", "root": "# ", "arrow": "❯ ", "only the folder": "~/src> ", "a name": "ops> ", "greater than": "> "} {
			cases[shell+", "+name] = undecidedCase{shell: shell, want: []string{"touch one", "touch two", "touch three"}, full: name != "greater than" && name != "a name",
				steps: []string{"echo hi\r", "PROMPT", "PS1='" + prompt + "'\r", "WAIT 500ms", "touch one\r", "WAIT 500ms", "touch two\r", "WAIT 500ms", "touch three\r", "WAIT 1700ms"}}
		}
		cases[shell+", typed while busy"] = undecidedCase{shell: shell, want: []string{"touch early1", "touch early2"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "sleep 1.2\r", "touch early1\r", "touch early2\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT"}}
		cases[shell+", a loop over several lines"] = undecidedCase{shell: shell, want: []string{"for i in 1 2; do", "echo item $i", "done"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "for i in 1 2; do\r", "WAIT 400ms", "echo item $i\r", "WAIT 400ms", "done\r", "PROMPT", "echo end\r", "PROMPT"}}
	}
	cases["zsh, a loop over several lines, pasted"] = undecidedCase{shell: "zsh", want: []string{"for i in 1 2; do", "echo item $i", "done"}, full: true,
		steps: []string{"echo hi\r", "PROMPT", "for i in 1 2; do\recho item $i\rdone\r", "PROMPT", "echo end\r", "PROMPT"}}
	runUndecided(t, cases)
}
