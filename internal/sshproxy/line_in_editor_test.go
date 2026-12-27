package sshproxy

import "testing"

// Ctrl-X Ctrl-E opens the line in an editor, and the shell runs what comes back. Bash 5.1 says at once that it has stopped reading the
// line. That does not mean that it ran the line as it was.
func TestLineOpenedInAnEditor(t *testing.T) {
	const fullScreen = "printf '\\033[?1049h\\033[H'; sleep 1; "
	edit := func(editor string) []string {
		return []string{"export EDITOR='sh ./" + editor + "'\r", "PROMPT", "touch made", "WAIT 300ms", "\x18\x05", "WAIT 2s", "PROMPT", "echo end\r", "PROMPT"}
	}
	cases := map[string]undecidedCase{}
	for _, shell := range []string{"linux", "bash"} {
		files := map[string]string{
			"changes": fullScreen + "echo 'touch other' > \"$1\"; printf '\\033[?1049l'",
			"cancels": fullScreen + ": > \"$1\"; printf '\\033[?1049l'; exit 1",
			"plain":   "echo 'touch other' > \"$1\"",
			"keeps":   "true",
		}
		cases[shell+", the editor changes the line"] = undecidedCase{shell: shell, files: files, want: []string{"touch other", "echo end"}, steps: edit("changes")}
		cases[shell+", the editor drops the line"] = undecidedCase{shell: shell, files: files, want: []string{"echo end"}, steps: edit("cancels")}
		cases[shell+", an editor without a screen of its own"] = undecidedCase{shell: shell, files: files, want: []string{"touch other", "echo end"}, steps: edit("plain")}
		cases[shell+", the line stays"] = undecidedCase{shell: shell, files: files, want: []string{unreadInput, "echo end"}, steps: edit("keeps")}
	}
	runUndecided(t, cases)
}
