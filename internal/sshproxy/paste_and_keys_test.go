package sshproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shellWith(t *testing.T, shell string, files map[string]string) *realShell {
	switch shell {
	case "linux":
		return inContainer(t, linuxBash, asFiles(files), newBash)
	case "ash":
		return inContainer(t, "alpine:3", asFiles(files), "sh -i")
	case "dash":
		r := startRealShell(t, "dash", "-i")
		for name, text := range files {
			if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	return shellWithFiles(t, shell, files)
}

// Someone pastes a command and the password for it, and the command is slow to ask. A shell with a line editor has turned off the echo
// of the terminal while the keys arrive, so the password is not on the screen, and not in the recording. If it is sent only later, it is.
func TestPastedPasswordStaysOffTheScreen(t *testing.T) {
	for _, shell := range []string{"zsh", "linux", "bash", "ash"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := shellWith(t, shell, map[string]string{"ask": "sleep 1.2; read -s -p 'Password: ' x; echo; echo got ${#x}"})
			run := map[bool]string{true: "sh ask", false: "bash ask"}[shell == "ash"]
			rowsPlay(r, "echo hi\r", "PROMPT", run+"\rhunter2\r")
			r.waitFor("got 7", 1)
			r.waitForPrompt()
			log := earlyShell(t, r)
			r.mu.Lock()
			defer r.mu.Unlock()
			if strings.Contains(r.output.String(), "hunter2") {
				t.Error("the password is on the screen, and so in the recording")
			}
			if log.holds("hunter2") {
				t.Error("LEAK: the password is in the log")
			}
		})
	}
}

// A program reads a single key on a row of its own, as in "Press y to go on". The next command has nothing to do with that key.
func TestCommandAfterASingleKey(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "linux", "ash", "dash"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := shellWith(t, shell, map[string]string{"ask": "echo 'Press y to go on'; read -n 1 x; exit"})
			run := map[bool]string{true: "sh ask\r", false: "bash ask\r"}[shell == "ash"]
			rowsPlay(r, "echo hi\r", "PROMPT", run)
			r.waitFor("Press y to go on", 1)
			rowsPlay(r, "WAIT 400ms", "y", "PROMPT", "WAIT 300ms", "touch made\r", "WAIT 400ms", "PROMPT")
			if log := earlyShell(t, r); !log.has("touch made") || log.alerts() > 0 {
				t.Errorf("the log should have \"touch made\", and no alert, got %d alerts", log.alerts())
			}
		})
	}
}

// Someone types a command while another one runs, and presses Enter once the prompt is there. A shell without a line editor runs it.
func TestCommandInFrontOfThePrompt(t *testing.T) {
	t.Parallel()
	r := shellWith(t, "dash", map[string]string{"ask": "sleep 1.2"})
	rowsPlay(r, "echo hi\r", "PROMPT", "bash ask\r", "WAIT 600ms", "touch made", "PROMPT", "WAIT 500ms", "\r", "WAIT 500ms", "PROMPT")
	log := earlyShell(t, r)
	if _, err := os.Stat(filepath.Join(r.dir, "made")); err != nil {
		t.Fatal("INVALID: the command did not run")
	}
	if !log.has("touch made") && log.alerts() == 0 {
		t.Error("SILENT: a command ran that is not in the log, and there is no alert")
	}
}

// Blank lines between pasted commands, and the line breaks of Windows. The log leaves out the first line that the shell does not show
// again, with an alert. If the paste begins with blank lines, nobody has used the prompt yet, and that goes for all of them.
func TestBlankLinesInAPasteWithoutAnEditor(t *testing.T) {
	for name, c := range map[string]struct {
		paste   string
		leftOut int
	}{"a blank line": {"true 1\r\rtrue 2\rtrue 3\r", 1}, "blank lines first": {"\r\rtrue 1\rtrue 2\rtrue 3\r", 3}, "from Windows": {"true 1\r\ntrue 2\r\ntrue 3\r\n", 1}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := startRealShell(t, "dash", "-i")
			rowsPlay(r, c.paste, "WAIT 1s", "PROMPT")
			log, got, leftOut := earlyShell(t, r), []string{}, 0
			for i, row := range log.rows {
				got = append(got, row.Command)
				if row.Command != fmt.Sprintf("true %d", i+1) {
					leftOut++
				}
			}
			if len(got) != 3 || leftOut > c.leftOut || log.alerts() < min(leftOut, 1) {
				t.Errorf("got %q with %d alerts", got, log.alerts())
			}
		})
	}
}
