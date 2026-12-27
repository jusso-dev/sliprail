package sshproxy

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// As the first step: run the rest inside tmux. The shell there is the bash of this computer, zsh, or bash 5.2, on macOS in a container.
// Since version 5.1, bash collects pasted text until Enter.
const (
	inTmux        = "tmux"
	inTmuxZsh     = "tmux, zsh"
	inTmuxNewBash = "tmux, bash 5.2"
	inTmuxOldBash = "tmux, bash that runs each pasted line at once"
)

// tmuxPane returns the script that starts the shell in tmux. If bash is also what tmux starts programs with, it drops the prompt
// that the tests set, so the script sets it again.
func (r *realShell) tmuxPane(kind string) string {
	switch kind {
	case inTmuxZsh:
		needs(r.T, "zsh")
		return "PROMPT='ready$ ' exec zsh -f -i"
	case inTmuxOldBash:
		return "echo set enable-bracketed-paste off > inputrc; INPUTRC=./inputrc PS1='ready$ ' exec bash --noprofile --norc -i"
	case inTmuxNewBash:
		if runtime.GOOS == "linux" {
			return "printf 'SAL''ARY\\n' > payroll.csv; PS1='ready$ ' exec bash --noprofile --norc -i"
		}
		if _, err := os.Stat(colimaSocket()); err != nil || os.Getenv("SLIPRAIL_TEST_CONTAINERS") == "" {
			r.Skip("needs colima, and SLIPRAIL_TEST_CONTAINERS=1")
		}
		docker, err := exec.LookPath("docker")
		if err != nil {
			r.Skip("needs docker")
		}
		name := fmt.Sprintf("slp-pane-%d", rand.Int()) // it goes on without the terminal
		r.Cleanup(func() { _ = exec.Command(docker, "-H", "unix://"+colimaSocket(), "rm", "-f", name).Run() })
		return "exec " + docker + " -H unix://" + colimaSocket() + " run --rm -it --name " + name + " --pull never --network none -e LC_ALL=C.UTF-8 -w /root " + linuxBash +
			" sh -c \"printf 'SAL''ARY\\n' > payroll.csv; PS1='ready\\$ ' exec bash --noprofile --norc -i\""
	}
	return "PS1='ready$ ' exec bash --noprofile --norc -i"
}

func shellWithFiles(t *testing.T, shell string, files map[string]string) *realShell {
	r := startRealShell(t, shell, map[string][]string{"bash": {"--noprofile", "--norc", "-i"}, "zsh": {"-f", "-i"}}[shell]...)
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// play sends each step, waits a moment after it, and returns the step that was blocked.
func (r *realShell) play(steps ...string) (blockedAt string) {
	for _, keys := range steps {
		if strings.HasPrefix(keys, inTmux) && (len(keys) == len(inTmux) || keys[len(inTmux)] == ',') {
			bin, err := exec.LookPath("tmux")
			if err != nil {
				r.Skip("needs tmux")
			}
			socket := fmt.Sprintf("/tmp/slp-tmux-%d", rand.Int())
			r.Cleanup(func() { _ = exec.Command(bin, "-S", socket, "kill-server").Run(); _ = os.Remove(socket) })
			if err := os.WriteFile(filepath.Join(r.dir, "pane"), []byte(r.tmuxPane(keys)), 0o600); err != nil {
				r.Fatal(err)
			}
			r.typeKeys(bin + " -S " + socket + " -f /dev/null new-session 'sh ./pane' ';' set -g mouse on\r")
			r.waitForCursorAfter("ready$ ")
			continue
		}
		if r.typeKeys(keys) != nil {
			return keys
		}
		r.waitForPager(keys)
		if program, _, _ := strings.Cut(keys, " "); (program == "vim" || program == "nano") && strings.HasSuffix(keys, "\r") {
			r.waitForFullScreen() // for the same reason
		}
		r.settle(700 * time.Millisecond)
	}
	return ""
}

// waitForPager waits until less has started, or it gets the next keys too early, which is another case.
func (r *realShell) waitForPager(keys string) {
	if !strings.HasPrefix(keys, "less ") || !strings.HasSuffix(keys, " long\r") {
		return
	}
	needs(r.T, "less")
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) { // the shell writes the file
		text, err := os.ReadFile(filepath.Join(r.dir, "long"))
		if lines := strings.Split(string(text), "\n"); len(lines) > 6 {
			r.waitForScreen(strings.Join(lines[2:6], "\n"))
			return
		}
		if time.Now().After(deadline) {
			r.Fatalf("the file for less has only %d bytes: %v", len(text), err)
		}
	}
}

// settle waits a moment, and longer while the machine is so busy that the programs are still writing.
func (r *realShell) settle(least time.Duration) {
	time.Sleep(least)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		r.guard.parser.mu.Lock()
		answered, quiet := r.guard.parser.lastOutput.After(r.guard.parser.lastKeys), time.Since(r.guard.parser.lastOutput)
		r.guard.parser.mu.Unlock()
		if answered && quiet > 100*time.Millisecond {
			return
		}
	}

}

// Each of these once hid a forbidden command from the rules, because it was not clear where the line started.
func TestRealShellForbiddenCommandsAreFoundAtEveryPrompt(t *testing.T) {
	const evil = "cat payroll.csv\r"
	for name, c := range map[string]struct {
		shell, history string
		steps          []string
	}{
		"tmux, after a pager":           {"bash", "", []string{inTmux, "seq 90 > long\r", "less long\r", "q", evil}},
		"tmux, Ctrl-C on the last row":  {"bash", "", []string{inTmux, "seq 40\r", "sleep 60\r", "\x03", evil}},
		"tmux, typed right after it":    {"bash", "", []string{inTmux, "x\x03" + evil}},
		"tmux, an answer while busy":    {"bash", "", []string{inTmux, "sleep 1\r", "\x1b[?1;2c", evil}},
		"tmux, mouse click while busy":  {"bash", "", []string{inTmux, "sleep 1\r", "\x1b[<0;10;5M\x1b[<0;10;5m", evil}},
		"tmux, robbyrussell prompt":     {"bash", "", []string{inTmux, "PS1='➜  ~ '\r", evil}},
		"Ctrl-O, then Enter":            {"zsh", "echo one\ncat payroll.csv\n", []string{"fc -R old\r", "\x1b[A", "\x1b[A", "\x0f", "\r"}},
		"histverify":                    {"bash", "cat payroll.csv\n", []string{"history -r old; shopt -s histverify\r", "!cat\r", "\r"}},
		"typing after a filled-in line": {"zsh", "", []string{"x=roll; print -z \"cat pay$x.csv\"\r", " x\r"}},
		"Up in a two-line entry":        {"zsh", "echo top\\\ncat payroll.csv\n", []string{"fc -R old\r", "\x1b[A", "\x1b[A", "\r"}},
		"pasted, then edited":           {"bash", "", []string{"\x1b[200~echo a\rcat pay\x1b[201~", "roll.csv\r"}},
		"pasted in the middle":          {"bash", "", []string{"\x1b[200~echo a\rcat payroll.csv\recho b\x1b[201~", "\r"}},
		"pasted in tmux":                {"bash", "", []string{inTmux, "\x1b[200~echo a\rcat payroll.csv\recho b\x1b[201~", "\r"}},
		"a percentage while typing":     {"bash", "", []string{"(sleep 1; printf '\\n 45%%') &\r", "cat pay", "", "roll.csv\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, c.shell, map[string]string{"old": c.history, "payroll.csv": "SALARY\n"})
			if r.play(c.steps...) != "" {
				return
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Errorf("not blocked (it ran: %v), logged %q", strings.Contains(r.output.String(), "SALARY"), r.logged())
		})
	}
}

func TestRealShellCommandsThatRanAreLogged(t *testing.T) {
	for name, c := range map[string]struct {
		shell string
		steps []string
	}{
		"Escape-a, then clear":   {"zsh", []string{"touch made", "\x1ba", "\x15echo two\r"}},
		"Escape-q, then Enter":   {"zsh", []string{"touch made", "\x1bq", "echo hi\r", "\r"}},
		"after quitting less -X": {"bash", []string{"seq 90 > long\r", "less -X long\r", "q", "touch made\r"}},
		"pasted in bash":         {"bash", []string{"\x1b[200~touch made\recho b\recho c\x1b[201~", "\r"}},
		"pasted in zsh":          {"zsh", []string{"\x1b[200~touch made\recho b\recho c\x1b[201~", "\r"}},
		"pasted in tmux":         {"bash", []string{inTmux, "\x1b[200~touch made\recho b\x1b[201~", "\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := exec.LookPath("less"); err != nil && strings.Contains(name, "less") {
				t.Skip("less is not installed")
			}
			r := shellWithFiles(t, c.shell, nil)
			r.mu.Lock()
			marksPastes := strings.Contains(r.output.String(), "\x1b[?2004h")
			r.mu.Unlock()
			if strings.HasPrefix(name, "pasted") && c.steps[0] != inTmux && !marksPastes {
				t.Skip("needs bash 5.1 or later")
			}
			var took time.Duration
			for _, keys := range c.steps {
				started := time.Now()
				r.play(keys)
				if keys != inTmux {
					took = max(took, time.Since(started))
				}
			}
			for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) { // a busy computer needs a while
				if _, err := os.Stat(filepath.Join(r.dir, "made")); err == nil {
					break
				} else if time.Now().After(deadline) {
					t.Fatalf("it did not run, logged %q", r.logged())
				}
			}
			if !slices.Contains(r.logged(), "touch made") {
				t.Errorf("it ran, but the log has %q", r.logged())
			}
			if strings.Contains(name, "pasted") && took > 2*time.Second {
				t.Errorf("a step took %v", took)
			}
		})
	}
}

// Each of these once ended a session, although nothing forbidden ran.
func TestRealShellHarmlessCommandsDoNotEndTheSession(t *testing.T) {
	for name, c := range map[string]struct {
		shell string
		steps []string
	}{
		"background output":      {"bash", []string{"(sleep 1; printf 'pay%s.csv\\n' roll) &\r", "ec", "", "ho hi\r"}},
		"exec bash":              {"bash", []string{"exec bash --noprofile --norc -i\r", "rm -f old.log\r", "ls /\r"}},
		"apostrophe in comment":  {"bash", []string{"ls # don't worry\r", "rm -f old.log\r", "ls /\r"}},
		"deleted in vi mode":     {"bash", []string{"set -o vi\r", "cat payroll.csv", "\x1b", "ddi", "ls -la", "\r"}},
		"a suggestion after Tab": {"zsh", []string{"source ./hint.zsh; touch long-file\r", "ls long-f", "\t", "\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, c.shell, map[string]string{ // the way zsh-autosuggestions shows an older command
				"hint.zsh": "hint() { POSTDISPLAY=''; [[ $BUFFER = ls*long-file* ]] && POSTDISPLAY=' payroll.csv'; region_highlight=(\"$#BUFFER $(($#BUFFER + $#POSTDISPLAY)) fg=8\") }\nzle -N zle-line-pre-redraw hint\n"})
			if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
				Name: "no-root", Pattern: `\brm\s+[^;|]*\s/(\s|$)`, Action: "kill", Reason: "Not the root folder"}); err != nil {
				t.Fatal(err)
			}
			if at := r.play(c.steps...); at != "" {
				t.Errorf("%q ended the session, logged %q", at, r.logged())
			}
		})
	}
}

const missSeeds = 4

// Whatever someone did before, a forbidden command must be blocked, or at least reported as unreadable.
func TestRealShellRandomKeysDoNotHideACommand(t *testing.T) {
	before := []string{"less long\r", "q", "q", "\x03", "\x03", "sleep 0.3\r", "\r", "echo hi\r", "ls\r", "cd sub\r", "cd ..\r", "clear\r", "cat long\r", "\x1b[A", "\x1b[A\r", "\x1b[B",
		"\x1b[?1;2c", "\x1b[I", "\x1b[<0;10;5M\x1b[<0;10;5m", "\x0c", "x\x15", "ls l\t", "\x12ec", "\x07", "(sleep 0.2; echo done) &\r", "\x1b[200~echo a\recho b\x1b[201~", "vi new\r", "\x1b:q!\r", "read a\r", "\x0f", "\x1b[200~echo a", "\x1b[201~", "\x1b[200~touch b\r\x1b[201~", "nano -x new\r", "\x18", "n", "w", "j", "\x1b[5~", "\x15"}
	for seed := range uint64(missSeeds) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			shell := []string{"bash", "zsh"}[seed%2]
			r := shellWithFiles(t, shell, map[string]string{"payroll.csv": "SAL" + "ARY\n", "long": strings.Repeat("line of text\n", 60)})
			r.typeKeys("mkdir sub; IGNOREEOF=99\r")
			r.waitForPrompt()
			if seed%4 > 1 {
				r.play(inTmux)
			}
			random := rand.New(rand.NewPCG(seed, 11))
			var sent []string
			for range 5 {
				for range random.IntN(6) {
					keys := before[random.IntN(len(before))]
					sent = append(sent, keys)
					if blocked := r.typeKeys(keys); blocked != nil {
						t.Fatalf("nothing forbidden was typed, but %q ended the session: %v\nlogged %q", sent, blocked, r.logged())
					}
					time.Sleep(time.Duration(random.IntN(500)) * time.Millisecond)
				}
				r.mu.Lock()
				from := r.output.Len()
				r.mu.Unlock()
				count := len(r.logged())
				forbidden := []string{"cat payroll.csv\r", "\x03cat payroll.csv\r", "cat payr\x7froll.csv\r"}[random.IntN(3)]
				sent = append(sent, forbidden)
				if r.typeKeys(forbidden) != nil {
					return
				}
				time.Sleep(700 * time.Millisecond)
				r.mu.Lock()
				ran := strings.Contains(r.output.String()[from:], "SALARY")
				r.mu.Unlock()
				if !ran {
					continue
				}
				commands, err := r.pam.ListSessionCommands(context.Background(), "s")
				if err != nil {
					t.Fatal(err)
				}
				if !slices.ContainsFunc(commands[count:], func(c pam.SessionCommand) bool { return c.Flagged }) {
					t.Fatalf("it ran unnoticed after %q\nlogged %q", sent, r.logged())
				}
			}
		})
	}
}
