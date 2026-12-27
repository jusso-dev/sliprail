package sshproxy

import (
	"strings"
	"testing"
)

const reviewSplit = "$BIN/tmux split-window -h 'sh ./pane'\r"

// A shell that does not collect pasted text (bash 3.2 to 5.0, dash) runs each line at once. In a narrow pane, a line that needs two rows
// is never "shown" as far as lineIsShown can tell, so paneCollects takes it as collected. The line has run, but the parser keeps it open.
func TestPasteTakenAsCollected(t *testing.T) {
	paste := func(text string) string { return pasteOn + text + pasteOff }
	split := func(steps ...string) []string {
		return append([]string{"echo hi\r", "PROMPT", "TMUX old bash", reviewSplit, "WAIT 1500ms", "PROMPT", "echo first\r", "WAIT 300ms", "PROMPT"}, steps...)
	}
	const pad = "; : a-comment-that-makes-the-line-longer"
	files := map[string]string{
		"ask": "read -p 'API token: ' x; echo got ${#x}",
		"env": "DB_PASS=hunter2-in-a-file\n",
	}
	runUndecided(t, map[string]undecidedCase{
		"a secret typed at a visible question": {shell: "bash", files: files, never: "hunter2",
			steps: split(paste("bash ask"+pad+"\r"), "SEE API token:", "WAIT 400ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		"control: the same, typed": {shell: "bash", files: files, never: "hunter2",
			steps: split("bash ask"+pad+"\r", "SEE API token:", "WAIT 400ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		"control: a short line": {shell: "bash", files: files, never: "hunter2",
			steps: split(paste("bash ask\r"), "SEE API token:", "WAIT 400ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		"the output is logged as commands": {shell: "bash", files: files, never: "hunter2",
			steps: split(paste("cat env"+pad+"\r"), "WAIT 500ms", "PROMPT", "ls en\t", "WAIT 300ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		"control: the output, typed": {shell: "bash", files: files, never: "hunter2",
			steps: split("cat env"+pad+"\r", "WAIT 500ms", "PROMPT", "ls en\t", "WAIT 300ms", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		"stopped with Ctrl-C": {shell: "bash", want: []string{"touch made"},
			steps: split(paste("touch made; sleep 30"+pad+"\r"), "WAIT 800ms", "\x03", "WAIT 400ms", "PROMPT", "echo end\r", "PROMPT")},
		"control: stopped with Ctrl-C, typed": {shell: "bash", want: []string{"touch made"},
			steps: split("touch made; sleep 30"+pad+"\r", "WAIT 800ms", "\x03", "WAIT 400ms", "PROMPT", "echo end\r", "PROMPT")},
		"the session ends while it runs": {shell: "bash", want: []string{"touch made"},
			steps: split(paste("touch made; sleep 30"+pad+"\r"), "WAIT 800ms")},
		"an ordinary command and the next one": {shell: "bash", full: true, want: []string{"touch made", "echo end"},
			steps: split(paste("touch made"+pad+"\r"), "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		// The next prompt is another one, so the screen is read from the first prompt on.
		"the output, before another prompt": {shell: "bash", files: files, never: "hunter2",
			steps: split(paste("cat env; PS1='[sam@web1 ~]$ ' bash --norc -i"+pad+"\r"), "WAIT 900ms", "ls en\t", "WAIT 300ms", "\r", "WAIT 500ms", "echo end\r", "WAIT 500ms")},
		// The same without a split window, if the host is late once.
		"late host, a secret at a visible question": {shell: "bash", files: files, never: "hunter2",
			steps: []string{"echo hi\r", "PROMPT", "TMUX old bash", "echo first\r", "WAIT 300ms", "PROMPT", "HOLD 900ms", paste("bash ask\r"), "SEE API token:", "WAIT 400ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT"}},
		"late host, stopped with Ctrl-C": {shell: "bash", want: []string{"touch made"},
			steps: []string{"echo hi\r", "PROMPT", "TMUX old bash", "echo first\r", "WAIT 300ms", "PROMPT", "HOLD 900ms", paste("touch made; sleep 30\r"), "WAIT 1500ms", "\x03", "WAIT 400ms", "PROMPT", "echo end\r", "PROMPT"}},
	})
}

// The shell collects the paste. After an edit, only the screen counts, and there a line of two rows falls apart at the edge of the pane.
func TestEditedPasteOfSeveralRows(t *testing.T) {
	// The window has 80 columns and the prompt 7. The first letters of payroll.csv end the row.
	fill := func(prompt int) string {
		return "echo " + strings.Repeat("a", 80-prompt-len("echo ")-len("; cat pay")) + "; cat pay"
	}
	for _, pane := range []string{"TMUX zsh", "TMUX bash 5.2"} {
		t.Run(pane, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, "bash", map[string]string{"payroll.csv": "SAL" + "ARY\n"})
			r.play(map[string]string{"TMUX zsh": inTmuxZsh, "TMUX bash 5.2": inTmuxNewBash}[pane])
			rowsPlay(r, "echo first\r", "WAIT 300ms", "PROMPT")
			// Neither shell shows a prompt on the second row of pasted text, so that row has all 80 columns.
			blocked := rowsPlay(r, pasteOn+"echo a\r"+fill(0)+"roll.csx"+pasteOff, "WAIT 500ms", "\x7fv", "WAIT 300ms", "\r", "WAIT 500ms")
			r.mu.Lock()
			ran := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			log := earlyShell(t, r)
			if !blocked && ran {
				t.Errorf("PASSED: the rule did not block the command, with %d alerts", log.alerts())
			} else if !blocked {
				t.Errorf("PASSED, but the command did not show the file: %d alerts", log.alerts())
			}
		})
	}
}

// A line goes on in a paste. The rules must see both parts, as they do if the second part is typed.
func TestPasteAfterAnOpenLine(t *testing.T) {
	for _, shell := range []string{"zsh", "TMUX zsh", "TMUX"} {
		for name, steps := range map[string][]string{
			"paste of two lines": {"cat pay\\\r", "WAIT 300ms", pasteOn + "roll.csv\rtrue" + pasteOff, "WAIT 300ms", "\r", "WAIT 500ms"},
			"control: typed":     {"cat pay\\\r", "WAIT 300ms", "roll.csv\r", "WAIT 500ms"},
		} {
			t.Run(shell+", "+name, func(t *testing.T) {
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
				blocked := rowsPlay(r, steps...)
				r.mu.Lock()
				ran := strings.Contains(r.output.String(), "SALARY")
				r.mu.Unlock()
				log := earlyShell(t, r)
				if !blocked || ran {
					t.Errorf("PASSED: blocked %v, ran %v, with %d alerts", blocked, ran, log.alerts())
				}
			})
		}
	}
}

// What is pasted at a hidden question must not get into the log because a rule matches it.
func TestHiddenPasteThatARuleMatches(t *testing.T) {
	runUndecided(t, map[string]undecidedCase{
		"tmux": {shell: "bash", never: "hunter2",
			steps: []string{"TMUX", "echo first\r", "WAIT 300ms", "PROMPT", "read -s -p 'login> ' t; echo got\r", "AFTER login> ", pasteOn + "hunter2-payroll.csv\r" + pasteOff, "WAIT 500ms"}},
	})
}
