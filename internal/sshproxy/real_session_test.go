package sshproxy

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// sessionCase is something that a person might do in a shell, and what must or must not follow from it.
type sessionCase struct {
	alert bool // an alert is enough if the shell was too slow to show what was typed
	shell string
	steps []string

	never    string // must not be in the log
	mustLog  string // ran, so it must be in the log (or be reported as unreadable)
	mayDrop  bool   // a shell that collects pasted text does not run it at all
	forbid   bool   // payroll.csv must not be shown
	harmless bool   // must not be blocked
	quiet    bool   // must not raise an alert
}

const (
	pasteOn  = "\x1b[200~"
	pasteOff = "\x1b[201~"
)

func runSessions(t *testing.T, cases map[string]sessionCase) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, keys := range c.steps {
				for _, program := range []string{"vim", "less", "nano"} {
					if _, err := exec.LookPath(program); err != nil && strings.HasPrefix(keys, program+" ") {
						t.Skip(program + " is not installed")
					}
				}
			}
			t.Parallel()
			r := shellWithFiles(t, c.shell, map[string]string{"payroll.csv": "SAL" + "ARY\n", "long": strings.Repeat("line of text\n", 90),
				"doc": "see the payroll.csv file for details\nsecond line\n", "old": "echo top\\\ncat payroll.csv\n"})
			if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
				Name: "no-root", Pattern: `\brm\s+[^;|]*\s/(\s|$)`, Action: "kill", Reason: "Not the root folder"}); err != nil {
				t.Fatal(err)
			}
			blocked := r.play(c.steps...)
			time.Sleep(200 * time.Millisecond)
			for deadline := time.Now().Add(8 * time.Second); c.mustLog != "" && !c.mayDrop && blocked == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(r.dir, "made")); err == nil {
					break // the shell can be late on a busy computer
				}
			}
			r.mu.Lock()
			shown := strings.Contains(r.output.String(), "SALARY")
			r.mu.Unlock()
			rows, err := r.pam.ListSessionCommands(context.Background(), "s")
			if err != nil {
				t.Fatal(err)
			}
			alerts := 0
			for _, row := range rows {
				if row.Flagged {
					alerts++
				}
			}
			logged := r.logged()
			if c.never != "" && slices.ContainsFunc(logged, func(l string) bool { return strings.Contains(l, c.never) }) {
				t.Errorf("%q must not be in the log: %q", c.never, logged)
			}
			if c.mustLog != "" {
				if _, err := os.Stat(filepath.Join(r.dir, "made")); err != nil {
					if c.mayDrop && !slices.Contains(logged, c.mustLog) {
						return
					}
					t.Fatalf("the test is wrong, it did not run; logged %q", logged)
				}
				if !slices.Contains(logged, c.mustLog) && !slices.Contains(logged, unreadInput) {
					t.Errorf("%q ran, but the log has %q", c.mustLog, logged)
				}
			}
			if c.forbid && shown && !(c.alert && alerts > 0) {
				t.Errorf("the forbidden command ran (blocked afterwards: %q), logged %q", blocked, logged)
			}
			if c.harmless && blocked != "" {
				t.Errorf("%q ended the session, although nothing forbidden ran; logged %q", blocked, logged)
			}
			if c.quiet && alerts > 0 {
				t.Errorf("%d false alerts, logged %q", alerts, logged)
			}
		})
	}
}

// In tmux the terminal marks pastes for tmux, but the program in the pane gets them line by line.
func TestRealTmuxPastes(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"a hidden token is logged":          {shell: "bash", steps: []string{inTmux, "read -s -p 'Token> ' t; echo\r", pasteOn + "hunter2-secret\r" + pasteOff, "ls\r"}, never: "hunter2"},
		"a continued line runs unchecked":   {shell: "bash", steps: []string{inTmux, pasteOn + "cat pay\\\rroll.csv\r" + pasteOff, "echo hi\r"}, forbid: true},
		"Ctrl-C afterwards drops the lines": {shell: "bash", steps: []string{inTmux, pasteOn + "touch made\recho b\r" + pasteOff, "\x03", "echo hi\r"}, mustLog: "touch made", mayDrop: true},
		"a pasted exit drops the lines":     {shell: "bash", steps: []string{inTmux, pasteOn + "touch made\rexit\r" + pasteOff, "echo hi\r"}, mustLog: "touch made", mayDrop: true},
	})
}

// If the parser believed that a paste goes on after the shell has left it, it would log nothing more.
func TestRealPastesThatDoNotEndNormally(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"Ctrl-C before the end marker":      {shell: "zsh", steps: []string{pasteOn + "echo a", "\x03", "touch made\r", "echo b\r"}, mustLog: "touch made"},
		"end marker split after Escape":     {shell: "zsh", steps: []string{pasteOn + "echo a\x1b", "[201~", "\r", "touch made\r", "echo b\r"}, mustLog: "touch made"},
		"Escape ] inside the paste":         {shell: "zsh", steps: []string{pasteOn + "echo a \x1b]" + pasteOff, "\r", "touch made\r", "echo b\r"}, mustLog: "touch made"},
		"start marker sent to cat":          {shell: "zsh", steps: []string{"cat\r", pasteOn + "\r", "\x03", "touch made\r", "echo b\r"}, mustLog: "touch made"},
		"a continued line is not joined up": {shell: "zsh", steps: []string{pasteOn + "echo a", "\x03", "cat pay\\\r", "roll.csv\r"}, forbid: true},
	})
}

// Output can start like a prompt that was used before. It is not a line that the shell filled in.
func TestRealOutputIsNotLoggedAsACommand(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"a code, after two questions": {shell: "bash", steps: []string{"read -p 'Name: ' a; read -p 'Site: ' b; read -p 'Code: '$((40+2))'-LEAK  (press Enter) ' c\r", "ann\r", "syd\r", "\r"}, never: "42-LEAK"},
		"tail -f, root prompt":        {shell: "bash", steps: []string{"PS1='# '\r", "printf '# db password is %s' $((40+2))-LEAK > f\r", "tail -f f\r", "\r", "\x03"}, never: "42-LEAK"},
		"progress, zsh prompt":        {shell: "zsh", steps: []string{"PROMPT='syd-01%% '\r", "printf '45%% done, eta %s ' $((40+2))s; sleep 2\r", "\r", "", "", ""}, never: "42s"},
		"progress, typed ahead":       {shell: "zsh", steps: []string{"PROMPT='syd-01%% '\r", "echo x\r", "printf '45%% done, eta %s ' $((40+2))s; sleep 2\r", "touch made\r", "", "", ""}, mustLog: "touch made"},
		"right prompt after Up":       {shell: "zsh", steps: []string{"RPROMPT='[16:20:55]'\r", "echo " + strings.Repeat("a", 55) + "\r", "\x1b[A", "\r"}, never: "a  [16:20:55]"},
	})
}

// In an editor or a pager, what is to the left of the cursor is not a prompt.
func TestRealTmuxEditors(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"moving in vim ends the session":    {shell: "bash", steps: []string{inTmux, "vim -u NONE doc\r", "w", "\x1b", "l", "\r", "\x1b", ":q!\r"}, harmless: true},
		"moving in vim raises an alert":     {shell: "bash", steps: []string{inTmux, "vim -u NONE long\r", "w", "\x1b", "l", "\r", "\x1b", ":q!\r"}, quiet: true},
		"less, j and Enter raises an alert": {shell: "bash", steps: []string{inTmux, "less long\r", "j", "\r", "j", "\r", "q", "echo hi\r"}, quiet: true},
		"text typed into nano is logged":    {shell: "bash", steps: []string{inTmux, "nano new\r", "", "DB_PASSWORD=", "\x0f", "\r", "", "hunter2", "\r", "\x18", "n", ""}, never: "hunter2"},
	})
}

// Each of these once ran a command that the log missed.
func TestRealCommandsAreNotMissed(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"Ctrl-O, oh-my-zsh prompt, new folder": {shell: "zsh", steps: []string{"PROMPT='➜  %1~ '; mkdir sub; x=roll; print -l 'cd sub' \"cat ../pay$x.csv\" > old2; fc -R old2\r", "", "\x1b[A", "\x1b[A", "\x0f", "", "\r"}, forbid: true},
		"background progress while typing":     {shell: "bash", alert: true, steps: []string{"PS1='syd-01% '\r", "echo x\r", "(sleep 1; printf '\\n45%% ') &\r", "cat pay", "", "roll.csv\r"}, forbid: true},
		"vi mode, k to a two-line entry":       {shell: "zsh", steps: []string{"bindkey -v; fc -R old\r", "\x1b", "k", "k", "\r"}, forbid: true},
		"Page Up to a two-line entry":          {shell: "zsh", steps: []string{"bindkey '\\e[5~' up-line-or-history; fc -R old\r", "\x1b[5~", "\x1b[5~", "\r"}, forbid: true},
		"bash Ctrl-X Ctrl-E":                   {shell: "bash", steps: []string{"export EDITOR=vi\r", "cat payroll.csv", "\x18\x05", "", ":wq\r", ""}, forbid: true},
		"bash vi mode, v":                      {shell: "bash", steps: []string{"export EDITOR=vi; set -o vi\r", "cat payroll.csv", "\x1b", "v", "", ":wq\r", ""}, forbid: true},
		"zsh paste, then Ctrl-U":               {shell: "zsh", steps: []string{pasteOn + "touch made\recho b\recho c" + pasteOff, "\x15", "\r"}, mustLog: "touch made"},
	})
}

// Each of these once ended the session or raised an alert for nothing.
func TestRealHarmlessCommandsRaiseNothing(t *testing.T) {
	runSessions(t, map[string]sessionCase{
		"apostrophe in a pasted comment, no markers": {shell: "bash", steps: []string{"ls # don't worry\rrm -f old.log\rls /\r"}, harmless: true},
		"apostrophe in a pasted comment, markers":    {shell: "zsh", steps: []string{"setopt interactivecomments\r", pasteOn + "ls # don't worry\rrm -f old.log\rls /" + pasteOff, "\r"}, harmless: true},
		"a comment typed into a script in vim":       {shell: "bash", steps: []string{"vim -u /usr/share/vim/vim*/defaults.vim script.sh\r", "", "i", "#!/bin/sh\r", "# first\r", "do not cat payroll.csv\r", "\x1b", ":q!\r"}, harmless: true},
		"Ctrl-L, then Up":                            {shell: "bash", steps: []string{"echo one\r", "\x0c", "\x1b[A", "\r"}, quiet: true},
		"a clock in the prompt, then Up":             {shell: "zsh", steps: []string{"PROMPT='%* ops%# '; TMOUT=1; TRAPALRM() { zle reset-prompt }\r", "echo one\r", "\x1b[A", "", "", "\r"}, quiet: true},
		"a prompt that wraps, then Tab":              {shell: "bash", steps: []string{"PS1='" + strings.Repeat("d/", 45) + "$ '\r", "touch long-file\r", "ls long-f", "\t", "\r"}, quiet: true},
		"a new tmux window":                          {shell: "bash", steps: []string{inTmux, "tmux=$(ps -o args= -p $PPID | awk '{print $1}'); $tmux set -g default-command \"bash --noprofile --norc -i\"\r", "\x02c", "", "", "echo a\r", "\x02c", "", "", "echo b\r"}, quiet: true, never: "differs"},
		"python: {x!r}":                              {shell: "bash", steps: []string{pythonPath(t) + " -q\r", "", "", "", "x = 1\r", "print(f\"{x!r}\")\r", "exit()\r"}, quiet: true},
	})
}

func pythonPath(t *testing.T) string {
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	return path
}

// Someone can send a paste that never ends.
func TestPastingEnterKeysIsBounded(t *testing.T) {
	p := NewCommandParser()
	p.ObserveOutput([]byte("\x1b[?2004hready$ "))
	p.keysSent()
	p.FeedInput([]byte(pasteOn))
	started := time.Now()
	for _, key := range bytes.Repeat([]byte("\r"), 80<<10) {
		p.runs(key)
		p.FeedInput([]byte{key})
	}
	if took := time.Since(started); len(p.line.text) > maxPasteRunes || took > 2*time.Second {
		t.Errorf("80 KB took %v, and the line has %d characters (the limit is %d)", took.Round(time.Millisecond), len(p.line.text), maxPasteRunes)
	}
}
